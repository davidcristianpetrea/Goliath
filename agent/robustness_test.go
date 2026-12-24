package agent

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/sqlfake"
	"github.com/Autumn-27/norma/llm"
)

// prove_goal must not tell the agent "marked met" when a write failed.
func TestProveGoalReportsFailedWrite(t *testing.T) {
	const goalID, factID = int64(1), int64(2)
	for _, tc := range []struct{ name, failing string }{
		{"link", "INSERT INTO exploration_edges"},
		{"state", "UPDATE exploration_nodes SET state"},
		{"none", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metWritten := false
			d := &db.DB{DB: sqlfake.Open(sqlfake.DB{
				Query: func(q string, args []any) (sqlfake.Rows, error) {
					if !strings.Contains(q, "FROM exploration_nodes WHERE id=$1") {
						return sqlfake.Rows{}, nil
					}
					id, kind, payload := args[0].(int64), db.KindGoal, `{"text":"g"}`
					if id == factID {
						kind, payload = db.KindFact, `{"confidence":"observed"}`
					}
					return sqlfake.Rows{Columns: make([]string, 10), Values: [][]driver.Value{
						{id, kind, []byte(payload), int64(0), "open", "", "", "", "", time.Now()}}}, nil
				},
				Exec: func(q string, _ []any) error {
					if tc.failing != "" && strings.Contains(q, tc.failing) {
						return errors.New("connection reset")
					}
					metWritten = metWritten || strings.Contains(q, "UPDATE exploration_nodes SET state")
					return nil
				},
			})}
			defer d.Close()
			ts := NewToolSet(d.Exploration(1), "planner")
			res := callGuardTool(t, ts.proveGoal(), `{"goal_id":1,"evidence_id":2,"reason":"x"}`)
			wantErr := tc.failing != ""
			if res.IsError != wantErr {
				t.Fatalf("IsError=%v, want %v: %s", res.IsError, wantErr, res.Flatten())
			}
			if metWritten == wantErr || ts.GoalMet {
				t.Fatalf("metWritten=%v GoalMet=%v", metWritten, ts.GoalMet)
			}
		})
	}
}

// The endpoint branch must pass on the documented "ip" as well as "service_ip". The
// store validates the IP before any write, so an invalid one shows it arrived.
func TestInsertAssetsEndpointReadsIP(t *testing.T) {
	d := &db.DB{DB: sqlfake.Open(sqlfake.DB{})}
	defer d.Close()
	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	for _, field := range []string{"ip", "service_ip"} {
		out := callInsertAssets(t, ts, map[string]any{"assets": []any{map[string]any{
			"type": "endpoint", "url": "https://app.example.com/a", "method": "GET", field: "not-an-ip"}}})
		errs, _ := out["errors"].([]any)
		if len(errs) != 1 || !strings.Contains(errs[0].(map[string]any)["error"].(string), "not-an-ip") {
			t.Errorf("%s was dropped: %v", field, out)
		}
	}
}

type panicHooks struct{}

func (panicHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) { panic("pre") }
func (panicHooks) PostToolUse(context.Context, string, []byte, []byte, bool)         { panic("post") }
func (panicHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return true, nil, "stop"
}

// A panic in a tool hook must not leave the tool goroutine, and the pre-call checks
// must fail closed.
func TestGuardHooksRecover(t *testing.T) {
	if guardHooks(nil) != nil {
		t.Fatal("no hooks must stay no hooks")
	}
	h := guardHooks(panicHooks{})
	if block, msg, _ := h.PreToolUse(context.Background(), "Bash", nil); !block || msg == "" {
		t.Fatalf("a panicking pre-tool hook must block the call, got block=%v msg=%q", block, msg)
	}
	h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	if prevent, _, msg := h.Stop(context.Background(), nil); !prevent || msg != "stop" {
		t.Fatal("Stop was not passed on")
	}
}

// WebFetch is added after AugmentTools and must still be guarded.
func TestWebFetchIsGuarded(t *testing.T) {
	tools := withWebFetch(context.Background(), nil, "", "")
	if _, ok := tools[0].(*guardedTool); !ok {
		t.Fatalf("WebFetch is %T, want a guarded tool", tools[0])
	}
}
