-- SH-1: per-task target-gate exemptions, so an in-scope host auto-seeded for one
-- bounty program (task) no longer exempts the same host in every other gated
-- task. The seeding path (server/bounty_task.go) writes here instead of into the
-- single global settings row target_gate_exempt_hosts. The gate consults a task's
-- own rows under COALESCE(task_id,0), mirroring target_pins. The FK cascades so a
-- task's seeds are removed when the task is deleted; the (task_id, host, port)
-- unique index de-dups, so the set cannot grow unbounded.
CREATE TABLE IF NOT EXISTS task_target_exempt_hosts (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host       TEXT NOT NULL,
    port       INTEGER NOT NULL,
    origin     TEXT NOT NULL DEFAULT 'system',
    note       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_target_exempt ON task_target_exempt_hosts (task_id, host, port);
CREATE INDEX IF NOT EXISTS idx_task_target_exempt_task ON task_target_exempt_hosts (task_id);
