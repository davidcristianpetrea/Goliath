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

// clearTaint drops a task's taint. Used by tests; not part of the runtime flow.
func clearTaint(taskID int64) { taint.Delete(taskID) }
