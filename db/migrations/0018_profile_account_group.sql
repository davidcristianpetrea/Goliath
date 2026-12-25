-- Optional label that groups LLM profiles into one "backend" with several
-- accounts in the console (e.g. two Anthropic keys under "Claude API").
-- Display only: the failover pool, rotation and role bindings never read it.
-- NULL = ungrouped. The idempotent schema in schema.sql supplies the live DDL;
-- this migration records the feature version.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS account_group TEXT;
