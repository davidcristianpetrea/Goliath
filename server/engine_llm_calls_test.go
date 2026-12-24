package server

import (
	"sync"
	"testing"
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
