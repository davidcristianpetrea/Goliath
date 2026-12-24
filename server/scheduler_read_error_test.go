package server

import (
	"errors"
	"maps"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// fakeSchedStore holds the scheduler state in memory. failRead fails the read of one
// state key, failEvents every event query. since records the watermarks queried.
type fakeSchedStore struct {
	state      map[string]string
	failRead   string
	failEvents bool
	failWrite  bool
	since      []int64
	writes     int
}

func (f *fakeSchedStore) GetSchedState(key string) (string, error) {
	if key == f.failRead {
		return "", errors.New("connection reset")
	}
	return f.state[key], nil
}

func (f *fakeSchedStore) SetSchedState(key, value string) error {
	if f.failWrite {
		return errors.New("connection reset")
	}
	f.writes++
	f.state[key] = value
	return nil
}

func (f *fakeSchedStore) events() ([]db.TaskEvent, error) {
	if f.failEvents {
		return nil, errors.New("connection reset")
	}
	return []db.TaskEvent{{NodeID: 7, TaskID: 7, Tool: "Bash"}, {NodeID: 9, TaskID: 9, Tool: "Bash"}}, nil
}

func (f *fakeSchedStore) eventsSince(id int64) ([]db.TaskEvent, error) {
	f.since = append(f.since, id)
	return f.events()
}

func (f *fakeSchedStore) ListEnabledTriggers() ([]*db.AgentTrigger, error) { return nil, nil }
func (f *fakeSchedStore) TouchTriggerFire(int64) error {
	if f.failWrite {
		return errors.New("connection reset")
	}
	return nil
}
func (f *fakeSchedStore) NewFindingsSince(id int64) ([]db.TaskEvent, error) { return f.eventsSince(id) }
func (f *fakeSchedStore) NewToolCallsSince(id int64) ([]db.TaskEvent, error) {
	return f.eventsSince(id)
}
func (f *fakeSchedStore) NewTasksSince(id int64) ([]db.TaskEvent, error) { return f.eventsSince(id) }
func (f *fakeSchedStore) MetGoals() ([]db.TaskEvent, error)              { return f.events() }
func (f *fakeSchedStore) TimedOutTasks() ([]db.TaskEvent, error)         { return f.events() }

var schedKeys = []string{schedKeyLastFinding, schedKeyFiredGoals, schedKeyFiredTimeouts, schedKeyLastToolCall, schedKeyLastTaskCreate}

func TestSchedulerSkipsTickOnStateReadError(t *testing.T) {
	// A nil server makes any attempted trigger run panic this test.
	triggers := []*db.AgentTrigger{{AgentKey: "x", OnFinding: true, OnGoalMet: true, OnTaskTimeout: true,
		OnTaskCreate: true, OnToolCall: true, ToolNames: []string{"Bash"}}}
	fire := map[string]func(*Scheduler){
		schedKeyLastFinding:    func(sc *Scheduler) { sc.fireFindings(triggers) },
		schedKeyFiredGoals:     func(sc *Scheduler) { sc.fireGoals(triggers) },
		schedKeyFiredTimeouts:  func(sc *Scheduler) { sc.fireTaskTimeouts(triggers) },
		schedKeyLastToolCall:   func(sc *Scheduler) { sc.fireToolCalls(triggers) },
		schedKeyLastTaskCreate: func(sc *Scheduler) { sc.fireTaskCreates(triggers) },
	}
	for _, key := range schedKeys {
		t.Run(key, func(t *testing.T) {
			f := &fakeSchedStore{state: map[string]string{key: "5"}, failRead: key}
			fire[key](&Scheduler{pg: f})
			if f.writes != 0 || len(f.since) != 0 {
				t.Fatalf("read error: writes=%d queried since %v, want the tick skipped", f.writes, f.since)
			}
			// An unreadable stored value is not "never ran" either.
			f = &fakeSchedStore{state: map[string]string{key: "garbage"}}
			fire[key](&Scheduler{pg: f})
			if f.writes != 0 || f.state[key] != "garbage" {
				t.Fatalf("unparsable state was overwritten with %q", f.state[key])
			}
			// The state can't be saved: nothing fires, so the retry can't fire twice.
			f = &fakeSchedStore{state: map[string]string{}, failWrite: true}
			fire[key](&Scheduler{pg: f})
			f.failWrite = false
			sc := &Scheduler{pg: f}
			func() {
				defer func() {
					if recover() == nil {
						t.Error("the next tick did not fire the pending events")
					}
				}()
				fire[key](sc)
			}()
			if f.writes != 1 {
				t.Errorf("state saved %d times, want once and before the fire", f.writes)
			}
		})
	}
}

func TestIntervalTriggerNotFiredWhenFireTimeNotSaved(t *testing.T) {
	// A nil server makes a fire panic.
	(&Scheduler{pg: &fakeSchedStore{failWrite: true}}).fireIntervals([]*db.AgentTrigger{{AgentKey: "x", IntervalSec: 60}})
}

func TestSchedulerInitDoesNotSeedOnReadError(t *testing.T) {
	stored := map[string]string{schedKeyLastFinding: "3", schedKeyFiredGoals: "[1]", schedKeyFiredTimeouts: "[2]",
		schedKeyLastToolCall: "4", schedKeyLastTaskCreate: "5"}
	for _, key := range schedKeys {
		f := &fakeSchedStore{state: maps.Clone(stored), failRead: key}
		sc := &Scheduler{pg: f}
		if sc.ensureInit() {
			t.Fatalf("%s: init reported success on a read error", key)
		}
		if !maps.Equal(f.state, stored) {
			t.Fatalf("%s: a failed read changed the state to %v", key, f.state)
		}
		f.failRead = ""
		if !sc.ensureInit() || !maps.Equal(f.state, stored) {
			t.Fatalf("%s: retry must succeed and keep the state, got %v", key, f.state)
		}
	}

	// First run: a failed event query must not seed an empty watermark (it would
	// replay the history on the next tick).
	f := &fakeSchedStore{state: map[string]string{}, failEvents: true}
	sc := &Scheduler{pg: f}
	if sc.ensureInit() || len(f.state) != 0 {
		t.Fatalf("seeded %v from a failed query", f.state)
	}
	f.failEvents = false
	if !sc.ensureInit() || f.state[schedKeyLastFinding] != "9" {
		t.Fatalf("retry must seed the newest id, got %v", f.state)
	}
	if set, err := sc.firedSet(schedKeyFiredGoals); err != nil || !set[7] || !set[9] {
		t.Fatalf("fired goals = %v, %v", set, err)
	}
}
