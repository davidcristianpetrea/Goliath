package server

import "testing"

// A worker whose intent claim expired and was re-claimed by a successor must only
// detach its OWN run. Before M-3 the live-run map was keyed by intent id alone, so
// the stale worker's detachWork deleted the successor's handle and cancelled its
// context — releasing the replacement's lease and settling the live run as stopped.
// The run handle now keys the detach, so a stale detach is a no-op for the successor.
func TestDetachWorkIgnoresSuccessorRun(t *testing.T) {
	e := &Engine{work: map[int64]*workExecution{}, steerBox: map[int64][]string{}}
	const intentID = int64(42)

	oldCancelled := false
	oldRun := e.registerWork(intentID, "token-old", func(error) { oldCancelled = true })

	// The old worker's claim expired; a successor re-claimed the same intent and
	// installed its own run handle over the map slot.
	newCancelled := false
	newRun := e.registerWork(intentID, "token-new", func(error) { newCancelled = true })

	// The stale worker finally returns and detaches.
	action, complete := e.detachWork(intentID, oldRun)
	complete(nil)
	if action != "" {
		t.Fatalf("stale detach returned a control action %q", action)
	}
	if newCancelled {
		t.Fatal("stale detach cancelled the successor's run (M-3 regression)")
	}
	if got := e.work[intentID]; got != newRun {
		t.Fatal("stale detach evicted the successor's run from the live-run map")
	}
	if !oldCancelled {
		t.Fatal("stale detach should still cancel its own (already-dead) run")
	}

	// The successor detaches itself cleanly.
	if _, complete2 := e.detachWork(intentID, newRun); true {
		complete2(nil)
	}
	if !newCancelled {
		t.Fatal("the successor's own detach should cancel its run")
	}
	if _, ok := e.work[intentID]; ok {
		t.Fatal("the successor's own detach should remove its run from the map")
	}
}

// detachWork on a nil run (never registered) must be a safe no-op.
func TestDetachWorkNilRunIsSafe(t *testing.T) {
	e := &Engine{work: map[int64]*workExecution{}, steerBox: map[int64][]string{}}
	action, complete := e.detachWork(7, nil)
	if action != "" {
		t.Fatalf("nil-run detach returned action %q", action)
	}
	complete(nil) // must not panic
}
