package server

import (
	"strconv"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/injection"
)

func TestEngineActiveLLMCallsConcurrent(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "42"
	const calls = 64

	var started sync.WaitGroup
	var release sync.WaitGroup
	var finished sync.WaitGroup
	started.Add(calls)
	finished.Add(calls)
	release.Add(1)
	for range calls {
		go func() {
			defer finished.Done()
			e.BeginLLMCall(taskID)
			started.Done()
			release.Wait()
			e.EndLLMCall(taskID)
		}()
	}
	started.Wait()
	if got := e.ActiveLLMCalls(taskID); got != calls {
		t.Fatalf("active calls = %d, want %d", got, calls)
	}
	release.Done()
	finished.Wait()
	if got := e.ActiveLLMCalls(taskID); got != 0 {
		t.Fatalf("active calls after completion = %d, want 0", got)
	}

	// A defensive extra end must never expose a negative UI count.
	e.EndLLMCall(taskID)
	if got := e.ActiveLLMCalls(taskID); got != 0 {
		t.Fatalf("active calls after extra end = %d, want 0", got)
	}
}

// OBS-1: the engine wraps each LLM call in a closure with `defer e.EndLLMCall`,
// so a panic between begin and end still balances the in-flight gauge. This
// exercises that pattern directly: a panicking body must leave ActiveLLMCalls at
// baseline, not permanently incremented (which would drift goliath_active_llm_calls
// upward on /metrics).
func TestEngineActiveLLMCallsBalanceOnPanic(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "7"

	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected the body to panic")
			}
		}()
		e.BeginLLMCall(taskID)
		defer e.EndLLMCall(taskID)
		panic("simulated LLM-call panic between begin and end")
	}()

	if got := e.ActiveLLMCalls(taskID); got != 0 {
		t.Fatalf("active calls after a panicking call = %d, want 0 (gauge leaked)", got)
	}
}

// PF-5: the remaining non-deferred gauge sites (engine_timeout.go's final planner
// round, goals.go's createGoals, server.go's main-agent Chat) were converted to the
// same `BeginLLMCall(); defer EndLLMCall()` closure. This exercises that exact
// shape against the real engine gauge: a panic inside the wrapped body must leave
// ActiveLLMCalls at baseline, matching the OBS-1 agent.plan/agent.execute sites.
func TestEngineActiveLLMCallsBalanceOnPanic_PF5Sites(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "905"

	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected the wrapped body to panic")
			}
		}()
		// Identical teardown shape to the converted PF-5 sites.
		e.BeginLLMCall(taskID)
		defer e.EndLLMCall(taskID)
		panic("simulated panic inside a PF-5 converted call site")
	}()

	if got := e.ActiveLLMCalls(taskID); got != 0 {
		t.Fatalf("active calls after a panicking PF-5 call = %d, want 0 (gauge leaked)", got)
	}
}

// PF-4: tearing down a task's per-task state evicts both the engine LLM-call map
// entry and the injection taint registry entry, so a long-lived server does not
// accumulate them without bound.
func TestStopTaskEvictsPerTaskMaps(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "88123"
	n, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		t.Fatalf("parse taskID: %v", err)
	}

	// Populate both per-task maps.
	e.BeginLLMCall(taskID)
	e.EndLLMCall(taskID)
	injection.MarkTainted(n)

	if _, ok := e.llmCalls.Load(taskID); !ok {
		t.Fatal("precondition: expected an llmCalls entry")
	}
	if !injection.Tainted(n) {
		t.Fatal("precondition: expected the task to be tainted")
	}

	e.StopTask(taskID)

	if _, ok := e.llmCalls.Load(taskID); ok {
		t.Fatal("llmCalls entry not evicted after StopTask")
	}
	if injection.Tainted(n) {
		t.Fatal("taint entry not evicted after StopTask")
	}
}
