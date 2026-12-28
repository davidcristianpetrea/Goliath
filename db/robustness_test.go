package db

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/sqlfake"
)

// jsonb rejects \u0000, so the outbox payload must not carry one (L-3).
func TestEnqueueActivityCleansNUL(t *testing.T) {
	var args []any
	d := &DB{DB: sqlfake.Open(sqlfake.DB{Exec: func(_ string, a []any) error { args = a; return nil }})}
	defer d.Close()
	err := d.Exploration(1).EnqueueActivity(Activity{Kind: "tool_result", Summary: "a\x00b", Detail: "c\x00d",
		Metadata: json.RawMessage(`{"k":"e\u0000f"}`)}, "bad\x00cause")
	if err != nil {
		t.Fatal(err)
	}
	payload, cause := args[1].(string), args[2].(string)
	if strings.Contains(payload, `\u0000`) || strings.Contains(payload+cause, "\x00") {
		t.Fatalf("NUL left in payload %q or cause %q", payload, cause)
	}
	got, err := unmarshalActivity([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	if got.Summary != "ab" || got.Detail != "cd" || string(got.Metadata) != `{"k":"ef"}` {
		t.Fatalf("record not preserved: %+v", got)
	}
}

// A seed whose flag can't be read must return the error and write nothing (L-6).
func TestSeedsReturnSettingsReadError(t *testing.T) {
	boom := errors.New("connection reset")
	writes := 0
	d := &DB{DB: sqlfake.Open(sqlfake.DB{
		Query: func(string, []any) (sqlfake.Rows, error) { return sqlfake.Rows{}, boom },
		Exec:  func(string, []any) error { writes++; return nil },
	})}
	defer d.Close()
	for name, seed := range map[string]func() error{
		"asset rules":            d.seedDefaultAssetInterceptRules,
		"intercept rules v1":     d.seedDefaultInterceptRules,
		"intercept rules v2":     d.seedDefaultInterceptRulesV2,
		"intercept rules v3":     d.seedDefaultInterceptRulesV3,
		"persistence rules":      d.seedPersistenceApprovalRules,
		"target gate exemptions": d.seedTargetGateExemptions,
		"builtin task templates": d.seedBuiltinTaskTemplates,
		"interactive shell":      d.seedInteractiveShellDefault,
		"browser MCP migration":  d.migrateStockBrowserMCP,
	} {
		if err := seed(); !errors.Is(err, boom) {
			t.Errorf("%s: err = %v, want the read error", name, err)
		}
	}
	if writes != 0 {
		t.Fatalf("%d writes after a failed read, want none", writes)
	}
}
