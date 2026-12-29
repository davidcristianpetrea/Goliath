-- OAST (out-of-band application security testing) callback fabric. Opt-in and
-- OFF by default: the listener only runs when ARTEX_OAST=1, but the tables are
-- created unconditionally (like other feature tables) so enabling the flag needs
-- no schema change. Provenance: adapted from failsafe-security/artex (AGPL-3.0).
--
-- A token is minted per task and embedded in a payload under test (blind SSRF,
-- SSRF-via-app, XXE, OOB injection). A callback that carries a known token is
-- appended to oast_interactions as EVIDENCE — captured like other out-of-band
-- traffic. Rows are append-only: the runtime never updates or deletes them, so
-- the evidence trail stays intact. Retention is an operator concern.
--
-- No foreign key to tasks on purpose: a token may be minted in a non-task (chat)
-- run (task_id 0), and captured hits are evidence that must outlive the task.
CREATE TABLE IF NOT EXISTS oast_tokens (
    token       TEXT PRIMARY KEY,
    task_id     BIGINT NOT NULL DEFAULT 0,
    label       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oast_tokens_task ON oast_tokens(task_id);

CREATE TABLE IF NOT EXISTS oast_interactions (
    id          BIGSERIAL PRIMARY KEY,
    token       TEXT NOT NULL,
    task_id     BIGINT NOT NULL DEFAULT 0,
    proto       TEXT NOT NULL DEFAULT 'http',
    method      TEXT NOT NULL DEFAULT '',
    host        TEXT NOT NULL DEFAULT '',
    path        TEXT NOT NULL DEFAULT '',
    peer        TEXT NOT NULL DEFAULT '',
    user_agent  TEXT NOT NULL DEFAULT '',
    body        TEXT NOT NULL DEFAULT '',
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_oast_interactions_token ON oast_interactions(token, id);
CREATE INDEX IF NOT EXISTS idx_oast_interactions_task ON oast_interactions(task_id, id);
