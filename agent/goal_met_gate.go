package agent

import (
	"fmt"
	"sync"
)

// Opt-in goal_met verified-finding gate (IMPROVEMENTS.md I-10 / R-FIND-3).
//
// The goal_met tool is an escape hatch that skips per-goal prove_goal and
// declares the whole task complete; with no goal nodes it completes a task
// immediately. The prompt forbids data-driven goal_met (untrusted_prompt.go),
// but nothing enforces it deterministically. This gate, when switched ON, makes
// goal_met refuse to finish a task unless the task carries at least one verified
// finding, or an explicit operator override is set on the run.
//
// It is OPT-IN and default OFF, so existing behaviour is preserved. The per-goal
// prove_goal path is left untouched (a non-HTTP goal still closes on an observed
// tool_output fact), and the operator override preserves a legitimate
// non-finding completion — together these keep the legitimate tool_output-fact
// completion path open.
var (
	goalMetRequireVerifiedMu   sync.RWMutex
	goalMetRequireVerifiedHook func() bool
)

// SetGoalMetRequireVerifiedFinding installs (or, with nil, removes) the hook
// that reports whether the requirement is currently ON. nil = OFF.
func SetGoalMetRequireVerifiedFinding(f func() bool) {
	goalMetRequireVerifiedMu.Lock()
	goalMetRequireVerifiedHook = f
	goalMetRequireVerifiedMu.Unlock()
}

// GoalMetRequireVerifiedFinding returns the current hook, or nil when none set.
func GoalMetRequireVerifiedFinding() func() bool {
	goalMetRequireVerifiedMu.RLock()
	defer goalMetRequireVerifiedMu.RUnlock()
	return goalMetRequireVerifiedHook
}

func goalMetRequireVerifiedFinding() bool {
	f := GoalMetRequireVerifiedFinding()
	return f != nil && f()
}

// enforceGoalMetFindingGate returns a refusal message when the opt-in
// verified-finding requirement is ON and unmet, else "". Count/DB errors and a
// missing task context fail CLOSED (refuse), so a DB hiccup or an orchestrator
// cross-task caller cannot wave through a premature or injected completion while
// the requirement is ON.
func (t *ToolSet) enforceGoalMetFindingGate() string {
	if !goalMetRequireVerifiedFinding() {
		return ""
	}
	if t.goalMetVerifiedOverride {
		return ""
	}
	count := t.countVerifiedFindings
	if count == nil && t.ts != nil {
		count = t.ts.CountVerifiedFindings
	}
	if count == nil || t.taskID <= 0 {
		return "goal_met refused: the verified-finding requirement is enabled but this task's findings could not be read; verify a finding (verification_status=verified) or set an operator override. The task stays open."
	}
	n, err := count(t.taskID)
	if err != nil {
		return fmt.Sprintf("goal_met refused (fail-closed): the verified-finding check failed (%v); the task stays open.", err)
	}
	if n == 0 {
		return "goal_met refused: the verified-finding requirement is enabled and this task has no verified finding. Verify a finding to L3 (verification_status=verified), prove the remaining goals one by one with prove_goal (a non-HTTP goal may close on an observed tool_output fact), or set an operator override for a legitimate non-finding completion. The task stays open."
	}
	return ""
}
