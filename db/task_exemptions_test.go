package db

import "testing"

// Per-task exemptions (SH-1) are stored and read back per task, de-duplicated,
// and torn down both explicitly and by the task-delete cascade. Needs Postgres;
// skipped when none is configured.
func TestTaskTargetExemptions(t *testing.T) {
	d := openTargetDB(t)
	a := targetTask(t, d, TaskCreateOptions{})
	b := targetTask(t, d, TaskCreateOptions{})

	seed := []TargetExemption{
		{Host: "api.example.com", Port: 443, Note: "in-scope"},
		{Host: "api.example.com", Port: 80, Note: "in-scope"},
	}
	n, err := d.AddTaskTargetExemptions(a.ID, seed, "system")
	if err != nil || n != 2 {
		t.Fatalf("AddTaskTargetExemptions(a) = %d, %v; want 2 inserted", n, err)
	}
	// Idempotent: the same seed inserts nothing new.
	if n, err := d.AddTaskTargetExemptions(a.ID, seed, "system"); err != nil || n != 0 {
		t.Fatalf("re-add = %d, %v; want 0 inserted (de-duped)", n, err)
	}

	got, err := d.TaskTargetExemptions(a.ID)
	if err != nil || len(got) != 2 {
		t.Fatalf("TaskTargetExemptions(a) = %+v, %v; want 2", got, err)
	}
	// Task b shares the host name but was never seeded: it must see nothing.
	if other, err := d.TaskTargetExemptions(b.ID); err != nil || len(other) != 0 {
		t.Fatalf("TaskTargetExemptions(b) = %+v, %v; want none (per-task isolation)", other, err)
	}

	// Explicit teardown removes only task a's rows.
	if removed, err := d.DeleteTaskTargetExemptions(a.ID); err != nil || removed != 2 {
		t.Fatalf("DeleteTaskTargetExemptions(a) = %d, %v; want 2", removed, err)
	}
	if got, err := d.TaskTargetExemptions(a.ID); err != nil || len(got) != 0 {
		t.Fatalf("after delete, TaskTargetExemptions(a) = %+v, %v; want none", got, err)
	}

	// FK cascade: re-seed, delete the task row, rows go with it.
	if _, err := d.AddTaskTargetExemptions(b.ID, seed, "system"); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTask(b.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := d.TaskTargetExemptions(b.ID); err != nil || len(got) != 0 {
		t.Fatalf("after task delete, exemptions = %+v, %v; want none (cascade)", got, err)
	}
}
