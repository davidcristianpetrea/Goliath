# Goliath architecture (code-level companion)

The [README](../README.md) has the overview and quick-start. This document records
the code-level map, the component diagram, the end-to-end execution flow, and the
trust boundaries that are easy to miss when reading packages in isolation.

> **Lineage.** Goliath is an AGPL-3.0 Go fork of
> [Autumn-27/ARTEX](https://github.com/Autumn-27/artex). The Go module path is still
> `github.com/Autumn-27/artex` (`go.mod:1`) and upstream package names (`artex`,
> `norma`) appear throughout. Goliath's own additions concentrate on deployment
> (LXC/no-Docker), local-LLM support, the deterministic false-positive guard, the
> opt-in network target gate, and the UI.

> **Deeper dives** (read these for any subsystem you are changing):
> - [subsystems/scope-enforcement.md](subsystems/scope-enforcement.md) — the target
>   gate, pins, exemptions, finding gate, and the `task_scope` layer (the honest
>   two-layer model).
> - [subsystems/triage-pipeline.md](subsystems/triage-pipeline.md) — FP guard, dedup,
>   verification gate.
> - [subsystems/finding-pipeline.md](subsystems/finding-pipeline.md) — goal → verified
>   finding with evidence.
> - [subsystems/bounty-scope-and-task-creation.md](subsystems/bounty-scope-and-task-creation.md)
>   — brief → `task_scope` + intercept rules.
> - [subsystems/orchestration-agent-loop.md](subsystems/orchestration-agent-loop.md)
>   — planner/worker/engine and the guardrails.
> - [DATA-MODEL.md](DATA-MODEL.md), [GLOSSARY.md](GLOSSARY.md).
> - [research/LANDSCAPE.md](research/LANDSCAPE.md),
>   [research/IMPROVEMENTS.md](research/IMPROVEMENTS.md) — comparables & roadmap.

## 1. The two graphs

Goliath keeps two linked graphs, both in PostgreSQL (`db/schema.sql`):

| Graph | Answers | Main tables | Code |
| --- | --- | --- | --- |
| **Asset graph** | *What exists?* | `companies`, `company_scope`, `assets`, `task_scope` | `db/assets.go`, `db/companies.go`, `db/company_scope.go`, `db/task_assets.go` |
| **Exploration graph** | *What was tried, with what result and why?* | `explorations`, `exploration_nodes`, `activity`, `intent_*`, `coverage_*` | `db/exploration.go`, `db/coverage_ledger.go`, `db/finding_assets.go` |

Anchors tie a finding to the assets that justify it (`db/finding_assets.go`).
Traffic snapshots are archived separately and referenced from findings
(`db/finding_traffic.go`, `db/finding_traffic_archive.go`, `traffic/archive.go`).

`db.Open` executes the idempotent `schema.sql` on every startup, then applies
pending numbered migrations from `db/migrations/*.sql`, recording name + SHA-256 in
`schema_migrations`. A published migration is never edited; fix forward with a new
one.

## 2. Package map

~214k lines of Go across ~1,100 files (`find . -name '*.go' | xargs wc -l`). The
largest packages are `server/` (~71k), `db/` (~46k), `agent/` (~30k) and
`traffic/` (~24k).

| Package | Responsibility | Notes |
| --- | --- | --- |
| `cmd/artex` | Process entry point | Flags (`-addr`, `-data`, `-proxy`), startup config snapshot, signal handling, graceful drain |
| `config` | Resolve config file + env | `Path`, `Load`, `PostgresDSN`, `SkillDir`, `KeyDir`, `Redact`. Env wins over file |
| `db` | All persistence | `DB`, independent stores; AES-256-GCM secret columns in `secrets.go` |
| `agent` | LLM roles and tools | `goals`, `planner`, `worker`, `mainagent`, `retester`; `ToolSet` in `tools.go`; tool catalog in `toolcatalog.go`; FP guard, triage, finding pipeline |
| `server` | HTTP API + orchestration | `net/http` mux (~270 routes), `Manager`, `Engine`, JWT auth, SSE broadcaster, bounty parser |
| `traffic` | Recording proxy | MITM proxy built on `go-mitmproxy`, replay, rewrite rules, body archive |
| `evidence` | Evidence store | Persisted request/response snapshots used by findings |
| `intercept` | Approval gate | Judge, argv grammar, **target gate**, pins, pin-at-dial, risk scoring (a `PreToolUse` hook) |
| `guard` | Hook wiring | Binds `intercept` decisions into Norma's hook registry; `NewTargetOnly` for planner/mainagent |
| `egress` / `egress-guard` | Noise governor | Per-host token bucket, jitter, concurrency caps, 429/503 backoff |
| `llmpool` / `llmrec` | Provider pool / recorder | Rotation, health, usage + raw wire capture |
| `mcphttp` | MCP client | HTTP/SSE transport for configured MCP servers |
| `notify` | Outbound notifications | Email, webhook, Telegram, Feishu, DingTalk with masking and SSRF guards |
| `report` | Deliverables | Markdown, CSV and JSON rendering of findings |
| `sidequestion` | Operator Q&A | Asks a human mid-run and suspends intent until answered |
| `enrich` / `knowledge` / `archivestore` / `chatbridge` | Support | Asset enrichment, skill/knowledge retrieval, task archival, chat bridges |
| `skills/` | Skill definitions | One `SKILL.md` per subdirectory, loaded from `SkillDir()` |

The frontend lives in `web/` (Next.js 16, React 19) and is embedded into the Go
binary via `server/webui_embed.go` when built with `-tags embedui`.

## 3. End-to-end flow: goal → finding with evidence

1. **Task creation.** A bounty brief is parsed (`server/bounty_parse.go`) into
   in/out-of-scope assets, deny constraints and credentials; the operator reviews;
   `Manager.CreateTaskWithOptions` → `db.CreateTaskWithOptions` writes the task, its
   scope (`task_scope`), its block/allow rules (`task_intercept_rules`), seed goals
   and the exploration graph in one transaction (`db/tasks.go:186`).
2. **Loop start.** `Engine.Run` (`server/engine.go`) starts a planner loop and N
   worker goroutines under a task-scoped context. The loops exist without an LLM;
   they idle until one is configured.
3. **Decomposition.** The `goals` role writes goals and operation constraints
   through `set_goals` / `set_constraints` (`agent/toolcatalog.go`,
   `agent/tools.go`).
4. **Planning.** `Planner.Plan` (`agent/planner.go`) reads the route, queries the
   asset graph, judges goals and emits intents (`addOneIntent`). Every intent is an
   exploration node, so it is auditable like any other activity.
5. **Execution.** `Worker.Execute` (`agent/worker.go`) claims an intent, runs tools
   with the guard hooks attached and writes observed facts back.
6. **Tools and traffic.** Shell and HTTP/WebFetch calls go through the recording
   proxy and the egress governor. Platform-owned HTTP clients use
   `intercept.PinnedDialer` and `intercept.RedirectCheck`, so a redirect or a direct
   retry is re-checked at dial time. Behind a proxy the pin is recorded name-only
   because the proxy makes the outbound connection.
7. **Findings.** `addFinding` (`agent/tools.go`) records severity, class, confidence
   and asset references; the finding passes the scope gate, the FP guard and the
   dedup judge, then `db/findings.go` persists it. Verification (POE ≥ L3 + verbatim
   quotes) is machine-checked and evidence is linked to captured traffic
   (`traffic/evidence.go`, `db/finding_traffic.go`).
8. **Completion.** `prove_goal` marks a goal met; the last met goal completes the
   task. `goal_met` is deliberately unbound by default because it bypasses per-goal
   proof.

## 4. Execution control

- **Per-task context:** pause/cancel/kill attach a named cause via
  `context.WithCancelCause` so the activity trace records who initiated a stop.
- **Per-intent control:** the UI can pause/cancel one intent; `steerBox` queues a
  planner course-correction that the worker's `PreToolUse` hook drains before the
  next tool call, re-planning without killing the run.
- **Delete barrier:** `Engine.BeginDelete` makes installing the barrier atomic with
  registering an in-flight operation; after it returns, no new task-owned writes are
  admitted and the task context is cancelled once existing writers drain.
- **Quiet mode:** an unchanged open-goal fingerprint suppresses redundant planning
  rounds while work is still in flight.

## 5. Trust boundaries

Goliath's security posture is **deterministic enforcement outside the model** —
the architecture the research literature now recommends for tool-using agents (see
[research/LANDSCAPE.md](research/LANDSCAPE.md)). The model can propose; it cannot
grant itself scope, forge a verified finding, or reach an unapproved host.

| Boundary | Implementation |
| --- | --- |
| Tool output → model | Norma's untrusted-output boundary: nonce-tagged markers around tool results. On by default; `ARTEX_UNTRUSTED_BOUNDARY=0` disables it (`agent/untrusted_boundary.go`) |
| Data → task state | The model may never add goals/targets/scope or end the task from tool/response data (`agent/untrusted_prompt.go:34`) |
| Command → host | Allow rules match one Bash simple command with the exact prefix; a pipeline, redirection, wrapper, substitution or expansion does not inherit an allow. Deny/ask rules inspect every simple command inside wrappers, lists and pipelines (`intercept/argv*.go`) |
| URL → network | Target gate + `PinnedDialer` + `RedirectCheck`: scope is re-decided against a fresh DNS lookup at dial time; without a proxy the client connects only to the compared addresses; with a proxy the pin is name-only. The gate reads **block rules + human pins + exemptions only** — not `task_scope`, not allow rules (`intercept/target_gate.go:36-38`) |
| Finding → scope | `report_finding` is rejected (fail-closed) against blocked/out-of-scope hosts, using block-then-allow rules (`agent/finding_gate.go`) |
| Finding → verified | Machine-checked: POE ≥ L3 and verbatim-matched evidence quotes against bound proof traffic (`db/finding_verification.go`, `agent/finding_workflow.go:260`) |
| Secrets → disk/log | `db/secrets.go` seals API keys, proxy creds, MCP env, task creds and captured auth headers with AES-256-GCM, nonce per value, AAD `table.column`. JWT keys live in `KeyDir()`. The boot snapshot logs only `config.Redact(dsn)` |
| Approval → audit | Every decision records the approver (`jwtSubject`), source and decision; history via `/api/intercept/history[/{id}]` and `/api/tasks/{id}/intercept-rules` |
| Self-improvement | RSI is measurement + shadow memory only; gates, scope/auth checks, prompt-injection defences and tool allowlists are never in any search space (`RSI.md`) |

## 6. Decisions (ADRs)

- **ADR-001 — Nonce-tagged untrusted output.** Tool output is framed with a per-run
  nonce rather than trusting the model to distinguish instructions from data.
- **ADR-002 — Pin at dial time.** A URL decision is not enough: DNS can change
  between the hook and the connection, so the dialer re-resolves and connects only to
  compared addresses.
- **ADR-003 — AES-GCM with per-column AAD.** Sealed values are bound to their table
  and column (and settings to their key), so a ciphertext cannot be moved to another
  field.
- **ADR-004 — Deterministic gates, advisory LLM.** The scope gates, FP guard and
  verification quote-check are deterministic and fail safe; the dedup/FP LLM judge is
  advisory and fails open. The model never mints authority.

## 7. Process & deployment model

- **Single Go binary** (`cmd/artex`) serving the HTTP API + embedded Next.js UI, a
  recording MITM proxy, and the orchestration engine, backed by **one PostgreSQL**.
- **Primary deployment: Proxmox LXC / Debian / Ubuntu**, no Docker, via
  `scripts/lxc-install.sh` + a systemd unit + `goliath-ctl`
  (`docs/lxc-deployment.md`, `docs/local-systemd-deployment.md`).
- **Docker Compose** remains supported (`docker-compose*.yml`).
- **Local/air-gapped LLMs** first-class (NVIDIA NIM, Ollama, vLLM, LM Studio,
  llama.cpp) alongside cloud providers, via the LLM pool.
- **CI** (`.github/workflows/ci.yml`): gofmt, `go build`, `go vet`, `go test -p 1`
  against a Postgres service, plus an online-index SQL apply/rollback check. 478
  `_test.go` files.

## 8. Where to look next

- `docs/OPS.md` — startup, configuration precedence, backup and key rotation.
- `docs/vulnerability-traffic-evidence.md` — how a finding keeps its receipts.
- `docs/traffic-rewrite-rules.md` — the rewrite engine.
- `docs/context-telemetry.md` — context/token telemetry.
- `RSI.md` — the self-improvement contract.
- `scripts/verify.sh` — reproduce the CI checks locally.
