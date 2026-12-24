package server

import (
	"context"
	"database/sql/driver"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/internal/sqlfake"
)

// A panic in a task loop is recovered, the loop runs again, and StopTask still ends it.
func TestTaskRoutinePanicRestartsLoop(t *testing.T) {
	old := taskRoutineRestartDelay
	taskRoutineRestartDelay = time.Millisecond
	t.Cleanup(func() { taskRoutineRestartDelay = old })

	e := NewEngine(nil)
	rt := e.registerTaskRoutines(context.Background(), "42", 1)
	var runs atomic.Int32
	again := make(chan struct{})
	runTaskRoutine(rt, func(ctx context.Context) {
		if runs.Add(1) == 1 {
			panic("boom")
		}
		close(again)
		<-ctx.Done()
	})
	select {
	case <-again:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop was not started again after the panic")
	}
	e.StopTask("42")
	if n := runs.Load(); n != 2 {
		t.Fatalf("loop ran %d times, want 2", n)
	}
}

// A panic inside a worker run fails that run: the intent settles as blocked and the
// run's handle, heartbeat and gauges are released.
func TestWorkerPanicBlocksIntent(t *testing.T) {
	var mu sync.Mutex
	var settled []any
	pg := &db.DB{DB: sqlfake.Open(sqlfake.DB{
		Query: func(q string, _ []any) (sqlfake.Rows, error) {
			if strings.Contains(q, "INSERT INTO activity") {
				return sqlfake.Rows{Columns: []string{"id"}, Values: [][]driver.Value{{int64(1)}}}, nil
			}
			return sqlfake.Rows{}, nil
		},
		Exec: func(q string, args []any) error {
			if strings.Contains(q, "unclaim_token=NULL") {
				mu.Lock()
				settled = append(settled, args[0])
				mu.Unlock()
			}
			return nil
		},
	})}
	t.Cleanup(func() { _ = pg.Close() })

	e := NewEngine(&Manager{pg: pg, tasks: map[string]*Task{}})
	task := &Task{ID: "42", Store: pg.Exploration(1), Guard: guard.New(), notify: make(chan struct{}, 1)}
	var worker *agent.Worker // a nil worker panics inside Execute
	if !e.runIntent(context.Background(), task, "work#1", worker, &db.Node{ID: 7, Kind: db.KindIntent}, "tok", "", "") {
		t.Fatal("runIntent reported no claimed intent")
	}
	if len(settled) != 1 || settled[0] != "blocked" {
		t.Fatalf("intent settled as %v, want [blocked]", settled)
	}
	if len(e.work) != 0 || e.ActiveLLMCalls("42") != 0 {
		t.Fatalf("run not released: work=%v llm calls=%d", e.work, e.ActiveLLMCalls("42"))
	}
}

func TestStopTaskEvictsFingerprintAndBaselines(t *testing.T) {
	e := NewEngine(nil)
	g := e.statefulGuardForTask()
	for _, id := range []string{"4", "42"} {
		e.goalFP.Store(id, "1,2")
		g.RecordBaseline(id, "app.example.com")
		g.AcquireMutationLease(id, "app.example.com", 1)
	}
	e.StopTask("4")
	if _, ok := e.goalFP.Load("4"); ok || g.HasBaseline("4", "app.example.com") {
		t.Fatal("the stopped task kept its goal fingerprint or baseline")
	}
	if ok, _ := g.AcquireMutationLease("4", "app.example.com", 2); !ok {
		t.Fatal("the stopped task kept its mutation lease")
	}
	if _, ok := e.goalFP.Load("42"); !ok || !g.HasBaseline("42", "app.example.com") {
		t.Fatal("another task's state was evicted")
	}
}
