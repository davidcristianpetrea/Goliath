package db

import (
	"encoding/json"
	"testing"
)

// Editing a goal's text must reopen it so the planner re-judges it. Before M-5,
// UpdateGoalPayload rewrote only the payload and left a met goal 'met'; the task
// revived to re-judge but, seeing no open goal, settled 'done' again — so changing
// a met goal's text appeared to work yet had no effect. HasOpenGoal is exactly the
// signal the engine's goalless branch consults, so asserting it flips to true
// proves the edit now reaches the planner.
func TestEditingMetGoalReopensIt(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "m-5 edit met goal")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) // cascades nodes
	es := d.Exploration(expID)

	gid, err := es.AddGoal(map[string]any{"text": "old goal", "vulnclass": "authz"}, "human")
	if err != nil {
		t.Fatal(err)
	}

	// The planner judged it met: no open goal remains.
	if err := es.SetNodeState(gid, "met"); err != nil {
		t.Fatal(err)
	}
	if open, err := es.HasOpenGoal(); err != nil || open {
		t.Fatalf("goal should be met (no open goal): open=%v err=%v", open, err)
	}

	// The human edits the goal text.
	if err := es.UpdateGoalPayload(gid, "new goal text", "authz"); err != nil {
		t.Fatal(err)
	}

	// It must be re-opened so the planner re-plans against it.
	if open, err := es.HasOpenGoal(); err != nil || !open {
		t.Fatalf("editing a met goal must reopen it: open=%v err=%v", open, err)
	}
	node, err := es.GetNode(gid)
	if err != nil || node == nil {
		t.Fatalf("read goal back: node=%v err=%v", node, err)
	}
	if node.State != "open" {
		t.Fatalf("goal state after edit = %q, want open", node.State)
	}

	// The edited text is persisted alongside the reopen.
	var payload struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Text != "new goal text" {
		t.Fatalf("goal text after edit = %q, want %q", payload.Text, "new goal text")
	}
}
