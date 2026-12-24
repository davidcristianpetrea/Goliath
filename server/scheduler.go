package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Scheduler drives P3 triggers: on each tick it fires due interval triggers and
// scans for new findings / newly-met goals (any task) to fire event triggers.
// Each fire enqueues a NEW conversation on the agent's per-agent trigger queue
// (StartTriggeredRun): fires for the same agent run one at a time in FIFO order,
// distinct agents still run concurrently. State is persisted (per-trigger last_fire
// + finding watermark + fired-goal set) so a restart resumes without double-firing.
// Triggers only attach to CUSTOM agents.
type Scheduler struct {
	s     *Server
	pg    schedStore
	tick  time.Duration
	ready bool // init has succeeded; only the Run goroutine touches it
}

// schedStore is the part of *db.DB the scheduler uses.
type schedStore interface {
	GetSchedState(key string) (string, error)
	SetSchedState(key, value string) error
	ListEnabledTriggers() ([]*db.AgentTrigger, error)
	TouchTriggerFire(id int64) error
	NewFindingsSince(lastID int64) ([]db.TaskEvent, error)
	NewToolCallsSince(lastID int64) ([]db.TaskEvent, error)
	NewTasksSince(lastID int64) ([]db.TaskEvent, error)
	MetGoals() ([]db.TaskEvent, error)
	TimedOutTasks() ([]db.TaskEvent, error)
}

const (
	schedKeyLastFinding    = "last_finding_id"    // watermark: max finding node id fired for
	schedKeyFiredGoals     = "fired_goals"        // JSON array of goal node ids already fired
	schedKeyFiredTimeouts  = "fired_timeouts"     // JSON array of task ids already fired for task timeout
	schedKeyLastToolCall   = "last_toolcall_id"   // watermark: max activity id fired for tool call
	schedKeyLastTaskCreate = "last_taskcreate_id" // watermark: max task id fired for task create
)

func newScheduler(s *Server) *Scheduler {
	sc := &Scheduler{s: s, tick: 5 * time.Second}
	if s.m.pg != nil { // keep pg a nil interface, not one holding a nil *db.DB
		sc.pg = s.m.pg
	}
	return sc
}

// Run loops until ctx is done, ticking the scheduler. Started once from server New.
func (sc *Scheduler) Run(ctx context.Context) {
	if sc.pg == nil {
		return
	}
	sc.ensureInit()
	t := time.NewTicker(sc.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sc.s.reconcileConcurrency() // concurrency cap: start queued tasks as free slots appear
			if sc.ensureInit() {
				sc.step()
			}
		}
	}
}

// init seeds the watermarks on first run so pre-existing findings/goals don't all
// fire at once — only events created AFTER the scheduler first starts count.
// Any read or write failure is returned: "could not read the state" is not "never
// ran", and seeding from a failed read would replay the whole history or skip
// events. Run retries init on the next tick and fires nothing until it succeeds;
// keys already seeded are left alone by the retry.
func (sc *Scheduler) init() error {
	watermark := func(since func(int64) ([]db.TaskEvent, error)) func() (string, error) {
		return func() (string, error) {
			evs, err := since(0)
			if err != nil {
				return "", err
			}
			var maxID int64
			for _, e := range evs {
				maxID = max(maxID, e.NodeID)
			}
			return strconv.FormatInt(maxID, 10), nil
		}
	}
	firedSet := func(list func() ([]db.TaskEvent, error)) func() (string, error) {
		return func() (string, error) {
			evs, err := list()
			if err != nil {
				return "", err
			}
			set := map[int64]bool{}
			for _, e := range evs {
				set[e.NodeID] = true
			}
			return encodeFiredSet(set), nil
		}
	}
	for _, seed := range []struct {
		key     string
		initial func() (string, error)
	}{
		{schedKeyLastFinding, watermark(sc.pg.NewFindingsSince)},
		{schedKeyFiredGoals, firedSet(sc.pg.MetGoals)},
		{schedKeyFiredTimeouts, firedSet(sc.pg.TimedOutTasks)},
		{schedKeyLastToolCall, watermark(sc.pg.NewToolCallsSince)},
		{schedKeyLastTaskCreate, watermark(sc.pg.NewTasksSince)},
	} {
		cur, err := sc.pg.GetSchedState(seed.key)
		if err != nil {
			return fmt.Errorf("read %s: %w", seed.key, err)
		}
		if cur != "" {
			continue
		}
		v, err := seed.initial()
		if err != nil {
			return fmt.Errorf("seed %s: %w", seed.key, err)
		}
		if err := sc.pg.SetSchedState(seed.key, v); err != nil {
			return fmt.Errorf("save %s: %w", seed.key, err)
		}
	}
	return nil
}

// ensureInit runs init until it has succeeded once and reports whether the
// scheduler may fire.
func (sc *Scheduler) ensureInit() bool {
	if sc.ready {
		return true
	}
	if err := sc.init(); err != nil {
		log.Printf("[scheduler] init failed, no trigger fires until it succeeds: %v", err)
		return false
	}
	sc.ready = true
	return true
}

func (sc *Scheduler) step() {
	triggers, err := sc.pg.ListEnabledTriggers()
	if err != nil {
		return
	}
	if len(triggers) == 0 {
		return
	}
	sc.fireIntervals(triggers)
	sc.fireFindings(triggers)
	sc.fireGoals(triggers)
	sc.fireTaskTimeouts(triggers)
	sc.fireToolCalls(triggers)
	sc.fireTaskCreates(triggers)
}

// fireIntervals fires triggers whose interval has elapsed since last_fire.
func (sc *Scheduler) fireIntervals(triggers []*db.AgentTrigger) {
	now := time.Now()
	for _, tr := range triggers {
		if tr.IntervalSec <= 0 {
			continue
		}
		due := tr.LastFire == nil || now.Sub(*tr.LastFire) >= time.Duration(tr.IntervalSec)*time.Second
		if !due {
			continue
		}
		// Saved before the fire, see advance: otherwise the trigger is due every tick.
		if err := sc.pg.TouchTriggerFire(tr.ID); err != nil {
			log.Printf("[scheduler] trigger %d not fired, saving its fire time failed: %v", tr.ID, err)
			continue
		}
		ctx := "\n\n[This run was triggered by the schedule]" + now.Format(" 2006-01-02 15:04:05 MST")
		sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Scheduled trigger · %s", now.Format("15:04")), tr.IntervalMessage+ctx, 0, false, "", "")
	}
}

// fireFindings fires on_finding triggers for findings above the persisted
// watermark (monotonic node id → no double-fire across restarts).
func (sc *Scheduler) fireFindings(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnFinding {
			want = append(want, tr)
		}
	}
	last, err := sc.watermark(schedKeyLastFinding)
	if err != nil {
		log.Printf("[scheduler] tick skipped: %v", err)
		return
	}
	events, err := sc.pg.NewFindingsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark whether or not any on_finding trigger is active: a
	// finding fires only for triggers live at the moment it appears. Otherwise a
	// trigger enabled later would replay the entire historical backlog at once.
	if !sc.advance(schedKeyLastFinding, last, events) || len(want) == 0 {
		return
	}
	for _, e := range events {
		msgCtx := fmt.Sprintf("\n\n[This run was triggered by a task finding]\nFinding: [%s/%s] %s",
			e.VulnClass, e.Severity, e.Summary)
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Finding trigger · task#%d", e.TaskID), tr.FindingMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
}

// fireGoals fires on_goal_met triggers for met goals not yet in the fired set.
func (sc *Scheduler) fireGoals(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnGoalMet {
			want = append(want, tr)
		}
	}
	events, err := sc.pg.MetGoals()
	if err != nil || len(events) == 0 {
		return
	}
	// Mark goals as consumed whether or not a trigger is active, so enabling an
	// on_goal_met trigger later doesn't replay every already-met goal.
	fired, err := sc.firedSet(schedKeyFiredGoals)
	if err != nil {
		log.Printf("[scheduler] tick skipped: %v", err)
		return
	}
	for _, e := range sc.consume(schedKeyFiredGoals, fired, events) {
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n[This run was triggered by a task goal completion]\nGoal met: %s", e.Summary)
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Goal trigger · task#%d", e.TaskID), tr.GoalMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
}

// fireTaskTimeouts fires on_task_timeout triggers for tasks that newly reached
// status='timeout'. Tasks time out in deadline order, not id order, so fired
// tasks are kept in a persisted set (like goals) rather than an id watermark:
// a watermark would skip an older task that times out after a newer one.
func (sc *Scheduler) fireTaskTimeouts(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskTimeout {
			want = append(want, tr)
		}
	}
	// Consume the timeouts even with no active trigger — see fireFindings.
	for _, e := range sc.newTaskTimeouts() {
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n[This run was triggered by a task timeout]"
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Timeout trigger · task#%d", e.TaskID), tr.TaskTimeoutMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
}

// newTaskTimeouts returns the timed-out tasks not fired for yet and records
// them as consumed.
func (sc *Scheduler) newTaskTimeouts() []db.TaskEvent {
	events, err := sc.pg.TimedOutTasks()
	if err != nil || len(events) == 0 {
		return nil
	}
	fired, err := sc.firedSet(schedKeyFiredTimeouts)
	if err != nil {
		log.Printf("[scheduler] tick skipped: %v", err)
		return nil
	}
	return sc.consume(schedKeyFiredTimeouts, fired, events)
}

// fireTaskCreates fires on_task_create triggers for tasks newly created above the
// persisted watermark (task id → no double-fire across restarts).
func (sc *Scheduler) fireTaskCreates(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskCreate {
			want = append(want, tr)
		}
	}
	last, err := sc.watermark(schedKeyLastTaskCreate)
	if err != nil {
		log.Printf("[scheduler] tick skipped: %v", err)
		return
	}
	events, err := sc.pg.NewTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	if !sc.advance(schedKeyLastTaskCreate, last, events) || len(want) == 0 {
		return
	}
	for _, e := range events {
		msgCtx := "\n\n[This run was triggered by task creation]"
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Task-create trigger · task#%d", e.TaskID), tr.TaskCreateMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
}

// fireToolCalls fires on_tool_call triggers for tool calls (tool_result rows) above
// the persisted watermark whose tool name is in the trigger's selected set. The fire
// message carries the task id/desc/goal + tool name + (truncated) input & output.
func (sc *Scheduler) fireToolCalls(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnToolCall && len(tr.ToolNames) > 0 {
			want = append(want, tr)
		}
	}
	last, err := sc.watermark(schedKeyLastToolCall)
	if err != nil {
		log.Printf("[scheduler] tick skipped: %v", err)
		return
	}
	events, err := sc.pg.NewToolCallsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	if !sc.advance(schedKeyLastToolCall, last, events) || len(want) == 0 {
		return
	}
	for _, e := range events {
		// A failed finding write has no committed finding to report. Keep other
		// tool-error triggers available for user-defined automation.
		if e.ToolIsErr && e.Tool == "report_finding" {
			continue
		}
		errTag := ""
		if e.ToolIsErr {
			errTag = "[error] "
		}
		msgCtx := fmt.Sprintf("\n\n[This run was triggered by a tool call]\nTool: %s\nInput: %s\nOutput: %s%s",
			e.Tool, trunc(e.ToolInput, 1500), errTag, trunc(e.ToolOutput, 1500))
		for _, tr := range want {
			if !containsFold(tr.ToolNames, e.Tool) {
				continue
			}
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Tool trigger · %s · task#%d", e.Tool, e.TaskID), tr.ToolCallMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
}

// containsFold reports whether name is in set (case-insensitive).
func containsFold(set []string, name string) bool {
	for _, s := range set {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// trunc caps s to max runes, appending an ellipsis + original length when cut.
func trunc(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("…(truncated, %d chars in total)", len(r))
}

// watermark reads a persisted max id. "" (never written) is 0. A failed read or an
// unparsable value is an error, never 0: a zero watermark replays the whole history.
func (sc *Scheduler) watermark(key string) (int64, error) {
	raw, err := sc.pg.GetSchedState(key)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", key, err)
	}
	if raw == "" {
		return 0, nil
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", key, err)
	}
	return id, nil
}

// firedSet reads a persisted id set, with the same rule as watermark: only a value
// that was never written is empty.
func (sc *Scheduler) firedSet(key string) (map[int64]bool, error) {
	raw, err := sc.pg.GetSchedState(key)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", key, err)
	}
	out := map[int64]bool{}
	if raw == "" {
		return out, nil
	}
	var ids []int64
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return nil, fmt.Errorf("parse %s: %w", key, err)
	}
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

func encodeFiredSet(set map[int64]bool) string {
	ids := make([]int64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	b, _ := json.Marshal(ids)
	return string(b)
}

// advance saves the watermark past events and reports whether they may fire. It runs
// before the fires: if the save fails nothing fires and the next tick retries, while
// firing first would start the same runs again on every tick until a save succeeds. The
// cost is that a crash between the save and the fires loses those fires; the trigger
// queue is in memory, so a crash loses queued fires anyway.
func (sc *Scheduler) advance(key string, last int64, events []db.TaskEvent) bool {
	for _, e := range events {
		last = max(last, e.NodeID)
	}
	if err := sc.pg.SetSchedState(key, strconv.FormatInt(last, 10)); err != nil {
		log.Printf("[scheduler] nothing fired, saving %s failed: %v", key, err)
		return false
	}
	return true
}

// consume is advance for the fired sets: it returns the events not in fired once they
// are saved as fired, or none when the save fails.
func (sc *Scheduler) consume(key string, fired map[int64]bool, events []db.TaskEvent) []db.TaskEvent {
	var out []db.TaskEvent
	for _, e := range events {
		if !fired[e.NodeID] {
			fired[e.NodeID] = true
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil
	}
	if err := sc.pg.SetSchedState(key, encodeFiredSet(fired)); err != nil {
		log.Printf("[scheduler] nothing fired, saving %s failed: %v", key, err)
		return nil
	}
	return out
}
