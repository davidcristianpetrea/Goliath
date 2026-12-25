-- Add the 'subscription' LLM backend: a profile that routes through a LOCAL
-- subscription bridge (the operator's own Claude Code / Antigravity account
-- re-exposed on loopback as an Anthropic-compatible endpoint). On the wire it is
-- the Anthropic Messages API and it carries no API key (the bridge owns the
-- credential), so only the format CHECK needs relaxing — no new columns.
-- The idempotent schema in schema.sql supplies the live DDL; this migration
-- records the feature version.
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai','anthropic','openai-responses','ollama','bedrock-gateway','subscription'));
