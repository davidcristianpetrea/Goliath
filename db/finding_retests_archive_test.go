package db

import (
	"testing"
)

// Archiving a task then restoring it must not lose the manual-retest history. The
// finding_retests rows cascade from findings ON DELETE, so before M-1 they were
// destroyed by the archive's finding delete and never recreated. This end-to-end
// test proves the verdict/evidence survive a full archive+restore round-trip.
func TestRetestHistorySurvivesArchiveRestore(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTask("retest archive round-trip", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "retestable", Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}

	// A completed retest with a concrete verdict and evidence.
	r, conv, created, err := d.CreateFindingRetest(t.Context(), f.FindingID, "check if still reproduces")
	if err != nil {
		t.Fatal(err)
	}
	if !created || conv == nil {
		t.Fatalf("expected a new retest + conversation, got created=%v conv=%v", created, conv)
	}
	if _, err = d.StartFindingRetest(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	if err = d.RecordFindingRetestResult(t.Context(), conv.ID, "reproduced", "still vulnerable", "PoC response body"); err != nil {
		t.Fatal(err)
	}
	// Recording a result does not itself finish the retest (status stays 'running');
	// move it to the terminal 'completed' state so this exercises the realistic case
	// of archiving finished retest work.
	if err = d.FinishFindingRetest(r.ID, "completed", "retest done"); err != nil {
		t.Fatal(err)
	}

	before, err := d.ListFindingRetests(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 1 || before[0].Verdict != "reproduced" || before[0].Status != "completed" {
		t.Fatalf("pre-archive retests = %+v, want one completed/reproduced verdict", before)
	}

	// Full archive round-trip.
	if err = d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := snapshot.DataCounts["finding_retests"]; got != 1 {
		t.Fatalf("snapshot captured %d finding_retests, want 1", got)
	}
	if err = d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/retest-archive-test.tar.zst", "fixture", 1, 1); err != nil {
		t.Fatal(err)
	}
	// The archive's finding delete cascaded the retest away in the hot store.
	if gone, err := d.ListFindingRetests(f.FindingID); err != nil {
		t.Fatal(err)
	} else if len(gone) != 0 {
		t.Fatalf("archived task should have no live retests, got %d", len(gone))
	}

	// Restore and confirm the retest history came back intact.
	if _, err = d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err = d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatal(err)
	}
	after, err := d.ListFindingRetests(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 1 {
		t.Fatalf("restored retests = %d, want 1 (data loss regressed)", len(after))
	}
	if after[0].Verdict != "reproduced" || after[0].Status != "completed" {
		t.Fatalf("restored retest verdict/status = %q/%q, want reproduced/completed", after[0].Verdict, after[0].Status)
	}
	if after[0].Evidence != "PoC response body" {
		t.Fatalf("restored retest evidence = %q, want the original PoC body", after[0].Evidence)
	}
}
