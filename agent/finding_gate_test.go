package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestReportFinding_FPGuardSuppressesAndAllowsForceRegister(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("fp guard gate", "verify fp guard pre-check", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	tool := ts.addFinding()

	// 1. Bearer-only CSRF should be suppressed without ForceRegister.
	payload, _ := json.Marshal(map[string]any{
		"vulnclass": "CSRF",
		"name":      "Missing CSRF on GraphQL POST",
		"severity":  "medium",
		"summary":   "GraphQL mutation lacks CSRF token",
		"evidence":  "POST /graphql Authorization: Bearer eyJ... -> 200 OK",
	})
	res := callGuardTool(t, tool, string(payload))
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "fp_guard_suppressed") {
		t.Fatalf("expected fp_guard_suppressed, got: %s", res.Flatten())
	}

	// 2. Normal IDOR finding should pass unimpeded.
	validPayload, _ := json.Marshal(map[string]any{
		"vulnclass": "IDOR",
		"name":      "Unauthorized private home invite minting",
		"severity":  "high",
		"summary":   "Non-member can call refreshHomeInviteLink on foreign homeId",
		"evidence":  "POST /graphql refreshHomeInviteLink -> 200 with invite link",
	})
	res2 := callGuardTool(t, tool, string(validPayload))
	if res2.IsError || !strings.Contains(res2.Flatten(), "finding recorded:") {
		t.Fatalf("expected valid finding to be recorded, got: %s", res2.Flatten())
	}

	// 3. ForceRegister=true should bypass advisory FP suppression.
	forcedPayload, _ := json.Marshal(map[string]any{
		"vulnclass":      "CSRF",
		"name":           "Missing CSRF on GraphQL POST",
		"severity":       "medium",
		"summary":        "GraphQL mutation lacks CSRF token",
		"evidence":       "POST /graphql Authorization: Bearer eyJ... -> 200 OK",
		"force_register": true,
	})
	res3 := callGuardTool(t, tool, string(forcedPayload))
	if res3.IsError || !strings.Contains(res3.Flatten(), "finding recorded:") {
		t.Fatalf("expected force_register=true to record finding, got: %s", res3.Flatten())
	}
}
