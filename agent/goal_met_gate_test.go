package agent

import (
	"errors"
	"testing"
)

// Exercises the opt-in goal_met verified-finding gate (IMPROVEMENTS.md I-10)
// through enforceGoalMetFindingGate, covering OFF (default), ON without a
// verified finding (refused), ON with an operator override (allowed), ON with a
// verified finding (allowed), and ON with a count error (fail closed).
func TestEnforceGoalMetFindingGate(t *testing.T) {
	// Restore the global hook after the test so other tests are unaffected.
	prev := GoalMetRequireVerifiedFinding()
	t.Cleanup(func() { SetGoalMetRequireVerifiedFinding(prev) })

	counter := func(n int, err error) func(int64) (int, error) {
		return func(int64) (int, error) { return n, err }
	}

	cases := []struct {
		name       string
		on         bool
		override   bool
		count      int
		countErr   error
		taskID     int64
		wantRefuse bool
	}{
		{name: "off: completes without a finding", on: false, count: 0, taskID: 1, wantRefuse: false},
		{name: "on, no verified finding: refused", on: true, count: 0, taskID: 1, wantRefuse: true},
		{name: "on, operator override: allowed", on: true, override: true, count: 0, taskID: 1, wantRefuse: false},
		{name: "on, one verified finding: allowed", on: true, count: 1, taskID: 1, wantRefuse: false},
		{name: "on, count error: fail closed", on: true, countErr: errors.New("db down"), taskID: 1, wantRefuse: true},
		{name: "on, no task context: fail closed", on: true, count: 1, taskID: 0, wantRefuse: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.on {
				SetGoalMetRequireVerifiedFinding(func() bool { return true })
			} else {
				SetGoalMetRequireVerifiedFinding(func() bool { return false })
			}
			ts := &ToolSet{
				taskID:                  tc.taskID,
				goalMetVerifiedOverride: tc.override,
				countVerifiedFindings:   counter(tc.count, tc.countErr),
			}
			msg := ts.enforceGoalMetFindingGate()
			if tc.wantRefuse && msg == "" {
				t.Fatalf("expected a refusal message, got none")
			}
			if !tc.wantRefuse && msg != "" {
				t.Fatalf("expected completion to be allowed, got refusal: %s", msg)
			}
		})
	}
}

// With the requirement OFF (hook unset), the gate must never consult the
// counter — a nil counter must not cause a refusal.
func TestGoalMetGateOffIgnoresCounter(t *testing.T) {
	prev := GoalMetRequireVerifiedFinding()
	t.Cleanup(func() { SetGoalMetRequireVerifiedFinding(prev) })
	SetGoalMetRequireVerifiedFinding(nil) // OFF

	ts := &ToolSet{taskID: 0, countVerifiedFindings: nil}
	if msg := ts.enforceGoalMetFindingGate(); msg != "" {
		t.Fatalf("gate OFF must allow completion, got refusal: %s", msg)
	}
}
