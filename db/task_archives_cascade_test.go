package db

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

// snapshotSavedTables is the set of task-owned tables SnapshotTaskArchive captures
// and restoreTaskArchive restores. Keep this in lockstep with the snapshot query
// list in snapshotTaskArchive; the cascade test below fails if an archived row's
// ON DELETE CASCADE child is neither saved here nor explicitly exempted.
var snapshotSavedTables = map[string]bool{
	"tasks": true, "explorations": true, "exploration_nodes": true, "exploration_edges": true,
	"exploration_anchors": true, "task_constraints": true, "activity": true, "task_relations": true,
	"task_asset_links": true, "task_llm_profiles": true, "task_scope": true, "findings": true,
	"finding_traffic_bindings": true, "traffic_evidence_snapshots": true, "finding_retests": true,
	"llm_records": true, "llm_usage": true, "skill_usage": true, "tool_usage": true,
	"intercept_pending": true, "side_question_sessions": true, "side_question_requests": true,
	"assets": true,
}

// archiveDeletedParents are the task-owned row sets whose deletion during archiving
// (CompleteTaskArchive) fires ON DELETE CASCADE to child tables. The tasks and
// explorations rows are intentionally excluded: archiving stubs them in place
// rather than deleting them, so their cascade children are not removed.
var archiveDeletedParents = []string{
	"findings", "exploration_nodes", "side_question_sessions", "task_relations",
	"task_asset_links", "task_llm_profiles", "task_scope", "task_constraints",
	"activity", "llm_records", "llm_usage", "skill_usage", "tool_usage",
	"intercept_pending", "assets",
}

// cascadeExemptChildren lists tables that cascade from an archived row but are
// intentionally NOT recreated on restore, with the reason. A table here is a
// deliberate decision to drop that data; everything else must be saved.
var cascadeExemptChildren = map[string]string{}

// parseCascadeChildren returns, for each parent table, the set of child tables
// that reference it with ON DELETE CASCADE, read straight from the embedded
// schema so the invariant tracks the real DDL.
func parseCascadeChildren(t *testing.T) map[string][]string {
	t.Helper()
	tableRe := regexp.MustCompile(`(?i)CREATE TABLE IF NOT EXISTS\s+(\w+)`)
	refRe := regexp.MustCompile(`(?i)REFERENCES\s+(\w+)\s*\(`)
	children := map[string][]string{}
	var current string
	for _, line := range strings.Split(schemaSQL, "\n") {
		if m := tableRe.FindStringSubmatch(line); m != nil {
			current = m[1]
			continue
		}
		if current == "" {
			continue
		}
		if !strings.Contains(strings.ToUpper(line), "ON DELETE CASCADE") {
			continue
		}
		if m := refRe.FindStringSubmatch(line); m != nil {
			parent := m[1]
			if parent == current {
				continue // self-reference, not relevant to archive cascades
			}
			children[parent] = append(children[parent], current)
		}
	}
	return children
}

// TestArchiveCascadeChildrenAreSavedOrExempt walks every table reachable by
// ON DELETE CASCADE from a row the archive deletes and asserts each one is either
// captured in the snapshot or explicitly exempted. Without this, a future table
// that cascades from findings/nodes/sessions (as finding_retests silently did,
// M-1) would be destroyed by archive+restore with no warning. Pure schema parse,
// no database required.
func TestArchiveCascadeChildrenAreSavedOrExempt(t *testing.T) {
	children := parseCascadeChildren(t)

	seen := map[string]bool{}
	queue := append([]string{}, archiveDeletedParents...)
	var missing []string
	for len(queue) > 0 {
		parent := queue[0]
		queue = queue[1:]
		for _, child := range children[parent] {
			if seen[child] {
				continue
			}
			seen[child] = true
			if !snapshotSavedTables[child] {
				if _, ok := cascadeExemptChildren[child]; !ok {
					missing = append(missing, child+" (cascades from "+parent+")")
					continue
				}
			}
			// A saved child may itself be deleted and cascade further; follow it.
			queue = append(queue, child)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Fatalf("archived rows cascade to tables that are neither saved in the snapshot nor exempted:\n  %s\n"+
			"add each to snapshotTaskArchive (and restore) or to cascadeExemptChildren with a reason",
			strings.Join(missing, "\n  "))
	}
}

// TestFindingRetestsIsSnapshotted guards the specific M-1 regression: the manual
// retest history must be in the saved-table set (and therefore the snapshot).
func TestFindingRetestsIsSnapshotted(t *testing.T) {
	if !snapshotSavedTables["finding_retests"] {
		t.Fatal("finding_retests must be captured by the archive snapshot (M-1)")
	}
	children := parseCascadeChildren(t)
	var found bool
	for _, c := range children["findings"] {
		if c == "finding_retests" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected finding_retests to cascade from findings in schema.sql")
	}
}
