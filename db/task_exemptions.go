package db

// Per-task target-gate exemptions (SH-1). A row exempts (host, port) only for
// its own task, consulted by the gate under the task scope exactly like
// target_pins — in contrast to TargetExemptions / SettingTargetExemptHosts,
// which is a single GLOBAL list. The auto pre-seed from a bounty brief's
// in-scope assets writes here so an in-scope host of one program never exempts
// the same host in another gated task.

// AddTaskTargetExemptions inserts exact (host, port) exemptions for a task,
// de-duplicating on (task_id, host, port). Entries must already be normalised
// and validated (intercept.SetExemptions-style); this method only persists them.
// It returns the number of rows newly inserted.
func (d *DB) AddTaskTargetExemptions(taskID int64, list []TargetExemption, origin string) (int, error) {
	if taskID <= 0 || len(list) == 0 {
		return 0, nil
	}
	if origin == "" {
		origin = "system"
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	inserted := 0
	for _, e := range list {
		if e.Host == "" || e.Port < 1 || e.Port > 65535 {
			continue
		}
		res, err := tx.Exec(`
INSERT INTO task_target_exempt_hosts(task_id, host, port, origin, note)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (task_id, host, port) DO NOTHING`, taskID, e.Host, e.Port, origin, e.Note)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			inserted++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return inserted, nil
}

// TaskTargetExemptions lists the exemptions stored for one task.
func (d *DB) TaskTargetExemptions(taskID int64) ([]TargetExemption, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`SELECT host, port, note FROM task_target_exempt_hosts
WHERE task_id=$1 ORDER BY host, port`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TargetExemption
	for rows.Next() {
		var e TargetExemption
		if err := rows.Scan(&e.Host, &e.Port, &e.Note); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteTaskTargetExemptions removes every exemption stored for one task and
// returns the number deleted. A task's rows also cascade away when the task row
// is deleted; this is the explicit teardown used on request.
func (d *DB) DeleteTaskTargetExemptions(taskID int64) (int, error) {
	if taskID <= 0 {
		return 0, nil
	}
	res, err := d.Exec(`DELETE FROM task_target_exempt_hosts WHERE task_id=$1`, taskID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
