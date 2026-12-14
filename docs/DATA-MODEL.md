# DATA-MODEL.md — Goliath database schema

> Ground truth: `db/schema.sql` (1625 lines), applied idempotently on every
> startup, followed by numbered migrations in `db/migrations/*.sql` recorded in
> `schema_migrations` (name + SHA-256). A published migration is never edited; fix
> forward (existing `docs/ARCHITECTURE.md` §1). Line references below are into
> `db/schema.sql` unless noted.

Postgres-specific features in use: `CIDR`/`INET` columns with GiST indexes
(`task_scope`), `JSONB` with GIN indexes (`findings.asset_ids`), `TEXT[]` arrays
(`target_pins.pinned_ips`), partial unique indexes, and `BEFORE UPDATE` triggers
for `updated_at`.

## Conventions

- **Validated-in-Go, not by CHECK:** several status/kind columns deliberately omit
  a DB `CHECK` so new values can be added without a migration; a server-side
  whitelist validates. This applies to `findings.status`,
  `findings.verification_status`, `target_pins.status`,
  `notification_channels.kind` (see the schema comments at each table).
- **Secrets at rest:** API keys, proxy creds, MCP env, task credentials and
  captured auth headers are sealed with AES-256-GCM, nonce per value, AAD
  `table.column` (`db/secrets.go`; existing `docs/ARCHITECTURE.md` §5).

## The two graphs

### Asset graph — "what exists?"

| Table | Line | Purpose |
|-------|------|---------|
| `companies` | 28 | Target organisations |
| `assets` | 41 | Hosts/domains/IPs/URLs discovered; the global, shared asset inventory |
| `company_scope` | 116 | Company-level scope definitions |
| `task_scope` | 766 | **Per-task range boundary** (filter basis for asset queries) |

`task_scope` columns (766–788): `kind ∈ {company, root_domain, subdomain, ip,
cidr, icp, keyword}`; `company_id` (for `company`), `domain` (root/subdomain),
`net CIDR` (ip/cidr), `value` (icp/keyword); `source ∈ {auto, agent, manual}`;
`expanded`, `reason`. Deduped per task via `uq_task_scope_v2` (789).
GiST index on `net`, btree on `domain`/`company_id` (792–794).

### Exploration graph — "what was tried, with what result and why?"

| Table | Line | Purpose |
|-------|------|---------|
| `explorations` | 154 | One per task; root of the reasoning graph |
| `exploration_nodes` | 171 | Goals, intents, facts, findings — every reasoning step |
| `exploration_edges` | 256 | Relations between nodes |
| `exploration_anchors` | 284 | Tie a finding to the assets that justify it |
| `task_constraints` | 295 | Operation constraints (e.g. parsed deny rules) |
| `activity` | 306 | Activity trace / audit stream |
| `coverage_ledger` / `_history` | 1595 / 1609 | Asset-coverage accounting |

An **origin fact** node (`state='origin'`) holds the task description + goal;
everything descends from it (`db/tasks.go:204-218`).

## Findings & evidence

### `findings` (1188)

Columns: `task_id` (FK, `ON DELETE SET NULL` — findings outlive tasks),
`node_id` (FK to exploration node), `vulnclass`, `name`, `severity`
(critical/high/medium/low, whitelist), `summary`, `evidence`, `worker`,
`asset_ids JSONB` (GIN-indexed, 1212), `status` (disposition, 9 values, whitelist,
1203–1205), `report` (Markdown, list-API-excluded), and — added by ALTER
(1255–1257) — `poe_level SMALLINT` and `verification_status TEXT` (default
`unverified`).

- **Disposition (`status`):** `pending / in_progress / confirmed / resolved /
  fixed / false_positive / ignored / duplicate / risk_accepted`.
- **Verification (`verification_status`):** `verified / unverified / blocked /
  not_assessed / false_positive` (`db/finding_verification.go:11`). The two axes
  are independent (see `subsystems/finding-pipeline.md`).

### `finding_retests` (1220)

Independent retest sessions: `finding_id` (FK, cascade), `conversation_id`
(unique), `status ∈ {pending,running,completed,failed,stopped}`, `verdict ∈
{'',reproduced,fixed,inconclusive}`, `snapshot JSONB`. Verdict stored separately
from the finding's disposition.

### Evidence tables

| Table | Line | Purpose |
|-------|------|---------|
| `traffic_evidence_snapshots` | 1269 | Persisted request/response snapshots |
| `finding_traffic_bindings` | 1286 | Links a finding to captured traffic |

Oversized bodies are archived out-of-row (`archivestore/`,
`db/finding_traffic_archive.go`).

## Scope enforcement tables (see `subsystems/scope-enforcement.md`)

### `asset_intercept_rules` (1364) — **global** block rules

`kind ∈ {exact_domain, exact_ip, exact_url, fuzzy_domain, fuzzy_ip, fuzzy_url,
cidr}`, `pattern`, `note`, `builtin`, `enabled`. No `action` column — these are
block/intercept rules only.

### `task_intercept_rules` (1391) — **per-task** block/allow rules

Same shape **plus `action ∈ {block, allow}`** (default `block`), keyed by
`task_id` (cascade). Enforcement contract (schema comment 1385–1390): match
interception rules (global ∪ task-block) first — a hit forbids the test; if nothing
hits **and** the task has enabled allow rules, some allow rule must hit, else
"testing not allowed".

> **Important distinction:** the **network target gate** reads only the *block*
> side of these rules and ignores allow rules entirely (`intercept/target_gate.go:36-38`).
> The *finding* scope gate and asset-ingest use the full block-then-allow contract
> (`db/asset_intercept_match.go:199`). Same tables, different consumers.

### `target_pins` (1148) — human-approved network targets

Written **only** by the decide endpoint (schema comment 1150; verified via
`db/target_pins.go:393` ← `writeTargetPin` ← `ResolveTargetRequest` ←
`Interceptor.Decide`). Columns: `task_id` / `conversation_id` (no FK — a pin
outlives its task/conversation as history), `host`, `port` (0 = all ports),
`version`, `pinned_ips TEXT[]`, `resolver`, `resolved_at`, `status ∈ {active,
superseded, revoked}`, `intercept_id`, `decided_by`, `decided_from`,
`name_only_effective`, `revoked_at`, `revoked_reason`. One active pin per
`(task, conversation, host, port)` via `uq_target_pins_active` (1171).

### `target_gate_exemption_log` (1181)

Append-only history of the exemption list (`settings` key
`target_gate_exempt_hosts`): `before`/`after` JSONB + `digest`.

### `intercept_rules` (1077) / `intercept_pending` (1101)

The generic tool-call approval system (distinct from asset/target rules):
`match_target ∈ {tool_name, tool_input}`, `match_type ∈ {string, regex, argv}`,
`action ∈ {allow, deny, ask}`, with timeout behaviour. `intercept_pending` holds
open approval requests, including **target approval requests** (via the
`target_key = '<host>:<port>'` column and `uq_intercept_pending_target`, 1144–1146),
with `decision_source` / `decided_by` recording who settled each.

## Agents, prompts, providers

| Table | Line | Purpose |
|-------|------|---------|
| `agents` | 796 | Agent definitions |
| `agent_prompts` | 836 | **Versioned** prompts (rollback = pointer change) |
| `agent_prompt_vars` | 852 | Prompt variable catalog |
| `llm_profiles` | 370 | Provider configs (sealed secrets) |
| `llm_profile_health` | 496 | Circuit-breaker / health |
| `mcp_servers` / `mcp_tools_cache` | 865 / 905 | MCP client config/cache |
| `task_llm_profiles` | 723 | Ordered per-task LLM failover chain |

## Tasks & credentials

| Table | Line | Purpose |
|-------|------|---------|
| `tasks` | 522 | Task rows (incl. `target_gate`, `coverage_enabled`, `plan_quiet_mode`, `llm_rotate`) |
| `task_relations` | 663 | Spawned-task lineage (NOT independent tasks) |
| `task_asset_links` | 675 | Task↔asset associations |
| `task_credentials` | 1419 | Per-task test accounts (local-only, UI-masked) |
| `task_archives` | 598 | Archived task state (`archivestore/`) |
| `task_categories` / `task_templates` | 510 / 640 | Classification / templates |

## Notifications (three-table split, 1445+)

Deliberately separated for **blast radius** (schema comment 1505–1527): the
finding-write transaction does one blind INSERT into `notification_events` and
never reads `notification_channels` or evaluates user filters, so a misconfigured
webhook can't abort the finding write. `notification_deliveries` carries fan-out
state/retries outside the transaction.

## RSI / lessons (shadow mode)

`rsi_lessons` (1547), `rsi_lesson_evidence` (1568), `rsi_lesson_usage` (1583):
evidence-gated lessons from closed tasks, in shadow mode only — no automatic
adoption (see `RSI.md`).

## Relationship diagram (text)

```
companies ──< company_scope
    │
    └─< assets >─┬─ task_asset_links >── tasks ──< task_scope
                 │                         │
                 │                         ├──< task_intercept_rules (block/allow)
                 │                         ├──< task_credentials
                 │                         ├──< task_llm_profiles
                 │                         └──1 explorations ──< exploration_nodes
                 │                                                    │ (finding node)
                 └──< findings >── finding_traffic_bindings >── traffic_evidence_snapshots
                        │  └──< finding_retests
                        └── exploration_anchors (finding ↔ justifying assets)

asset_intercept_rules (global block)   ─┐
task_intercept_rules  (per-task)        ├─ read by: network target gate (block only),
target_pins (human-approved)            │           finding gate (block+allow),
target_gate_exemption_log               ┘           asset-ingest (block+allow)
```
