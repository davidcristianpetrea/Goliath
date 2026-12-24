package injection

import "sync"

// Taint registry (I-16). When the detector flags an injection signature in a
// task's untrusted input, that task id is recorded here. The finding gate
// consults it: a finding that would otherwise be verified in a tainted task is
// downgraded to a blocked/needs-human-review state instead, because an injected
// span may have fed the finding. The link is deliberately coarse (per task, not
// per span): over-blocking fails toward human review, which is the safe side.
//
// The registry is a process-global, concurrency-safe set keyed by the DB task id
// (bigint). It is in this leaf package so both the detector hook (server engine,
// which has the task id) and the finding gate (server verification, which has the
// finding's task id) can reach it without an import cycle. It is intentionally
// in-memory: a restart clears it, which only relaxes the advisory gate — the
// recorded activity-trace signal and the metric are the durable evidence.
var taint sync.Map // taskID int64 -> struct{}

// MarkTainted records that an injection signature was seen in the given task's
// untrusted input. taskID <= 0 is ignored. Safe for concurrent use.
func MarkTainted(taskID int64) {
	if taskID <= 0 {
		return
	}
	taint.Store(taskID, struct{}{})
}

// Tainted reports whether the given task has had an injection signature flagged.
// taskID <= 0 returns false.
func Tainted(taskID int64) bool {
	if taskID <= 0 {
		return false
	}
	_, ok := taint.Load(taskID)
	return ok
}

// ClearTaint drops a task's taint. The engine calls it when it tears down a
// task's per-task state (task deletion), so the registry does not grow without
// bound on a long-lived server.
//
// Eviction is deliberately wired to task teardown, NOT to a task merely reaching
// a terminal status (done/failed): the finding gate reads Tainted during
// verification, and a finding on a terminal-but-still-present task can be
// re-verified at any time via the reverify endpoint
// (server/finding_verification.go). Evicting at terminal status would silently
// un-taint such a task and let an injection-influenced finding be trusted.
// At teardown the task's findings are gone too, so the read is moot and eviction
// is safe. taskID <= 0 is ignored.
func ClearTaint(taskID int64) {
	if taskID <= 0 {
		return
	}
	taint.Delete(taskID)
}

// clearTaint is the test-only helper; it delegates to the exported ClearTaint.
func clearTaint(taskID int64) { ClearTaint(taskID) }
