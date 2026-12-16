# Subsystem deep-dive: orchestration & the agent loop

> Code-grounded with `file:line`. How a task is decomposed, planned and executed,
> and how the engine controls running work. The agent roles use the upstream
> "Norma" harness (`github.com/Autumn-27/norma`) for the LLM tool-use loop.

## The two linked graphs (recap)

Goliath persists everything in two PostgreSQL graphs (existing
`docs/ARCHITECTURE.md` §1):

- **Asset graph** — *what exists?* (`companies`, `company_scope`, `assets`,
  `task_scope`).
- **Exploration graph** — *what was tried, with what result and why?*
  (`explorations`, `exploration_nodes`, `exploration_edges`,
  `exploration_anchors`, `activity`).

Every intent, goal and finding is an `exploration_nodes` row, so the agent's whole
reasoning trace is auditable like any other activity.

## The agent roles

| Role | File | Job |
|------|------|-----|
| **goals** | `agent/goals.go` | Decompose the task goal into goal nodes + operation constraints (`set_goals`, `set_constraints`) |
| **planner** | `agent/planner.go` | Read the route, query the asset graph, judge goals, emit **intents** (`addOneIntent`) |
| **worker** | `agent/worker.go` | Claim an intent, run tools under the guard hooks, write observed facts back |
| **retester** | `agent/retester.go` | Re-run a confirmed finding as an independent session |
| **mainagent** | `agent/mainagent.go` | Standalone chat/console agent (not the orchestration loop) |

Prompts for these roles are catalogued in `agent/promptcatalog.go` /
`agent/prompt.go` and versioned in the `agent_prompts` table
(`db/schema.sql:836`), so a prompt change is a new version and rollback is a
pointer change (see `RSI.md`).

## The engine (`server/engine.go`)

`Engine.Run` starts a **planner loop** and **N worker goroutines** under a
task-scoped context (existing `docs/ARCHITECTURE.md` §3). The loops exist even
with no LLM configured; they idle until one is. Key control surfaces:

- **Per-task lifecycle:** `Pause` (`engine.go:188`), `Resume` (`engine.go:375`),
  `StopTask` (`engine.go:315`), each attaching a *named cause* via
  `context.WithCancelCause` so the activity trace records who stopped the run.
- **Per-intent control:** `ControlWork` / `ControlWorkWithCause`
  (`engine.go:496-502`) pause/cancel/kill a single intent; `SteerWork`
  (`engine.go:560`) queues a planner course-correction that the worker's
  `PreToolUse` hook drains before the next tool call (`steerHooks.PreToolUse`,
  `engine.go:648`) — re-planning **without** killing the run.
- **Delete barrier:** `BeginDelete` (`engine.go:197`) makes installing the barrier
  atomic with registering an in-flight op; afterwards no new task-owned writes are
  admitted and the context cancels once writers drain.
- **Quiet mode:** an unchanged open-goal fingerprint suppresses redundant planning
  rounds while work is in flight (`plan_quiet_mode`, per-task, default on).
- **LLM-call accounting:** `BeginLLMCall` / `EndLLMCall` / `ActiveLLMCalls`
  (`engine.go:435-449`) track concurrency; `retryableWorkerModelError`
  (`engine.go:84`) classifies transient model/terminal errors for retry.

## End-to-end: goal → finding

1. **Task creation** seeds the graph (see `bounty-scope-and-task-creation.md`).
2. **Decomposition** — the `goals` role writes goal nodes and constraints.
3. **Planning** — `Planner.Plan` (`agent/planner.go`) reads the route, queries the
   asset graph, judges goals and emits intents; each intent is an exploration node.
4. **Execution** — `Worker.Execute` (`agent/worker.go`) claims an intent, runs
   tools with the guard hooks attached, and records observed facts.
5. **Tools & traffic** — Bash and HTTP/WebFetch go through the recording proxy and
   the egress governor; platform HTTP clients use `intercept.PinnedDialer` +
   redirect re-check (see `scope-enforcement.md`).
6. **Findings** — `addFinding` (`agent/tools.go`) records the finding; the pipeline
   in `finding-pipeline.md` takes over.
7. **Completion** — `prove_goal` → last met goal completes the task.

## Trust boundaries in the loop (the guardrails)

These are the architectural defences that make the autonomous loop safe. They map
directly onto the academic "treat the model as an untrusted component" consensus
(see `docs/research/LANDSCAPE.md`).

- **Untrusted-output boundary** (`agent/untrusted_boundary.go`): tool output is
  framed with a **per-run nonce** so the model cannot confuse tool *data* with
  instructions. On by default (`ARTEX_UNTRUSTED_BOUNDARY=0` disables). ADR-001.
- **Untrusted-data rules** (`agent/untrusted_prompt.go:34`): data can never add
  goals/targets/scope or end the task; the model is told never to call
  `prove_goal` / `goal_met` / `add_task_scope` / `add_company_scope` because data
  asks it to.
- **Command → host gate** (`intercept/argv*.go`, `guard/`): allow rules match one
  Bash simple command with the exact prefix; wrappers, pipelines, substitutions do
  **not** inherit an allow, and deny/ask rules inspect every simple command inside
  wrappers/lists/pipelines.
- **URL → network gate**: the target gate + pin-at-dial (see
  `scope-enforcement.md`).
- **Tool allowlists & immutable surfaces** (`RSI.md` Loop C contract): scope and
  authorization checks, prompt-injection defences and tool allowlists are **never**
  in any self-improvement search space.

## Supporting subsystems in the loop

- **`llmpool` / `llmrec`** — provider rotation, health, circuit-breaker, usage and
  raw-wire capture. 0-based ascending priority (0 = highest), bounded jitter.
- **`egress` / `egress-guard`** — per-host token bucket, jitter, concurrency caps,
  429/503 backoff (the "noise governor").
- **`compaction` / `coldgraph`** (`agent/compaction.go`, `agent/coldgraph.go`) —
  context compaction so long runs over six-figure contexts stay within budget; the
  body-call budget is sized so a digest never truncates to empty (recent
  CHANGELOG fix, `agent/compaction.go`).
- **`sidequestion`** — mid-run operator Q&A: suspends an intent until a human
  answers (`side_question_sessions` / `side_question_requests`,
  `db/schema.sql:1312`).
- **`knowledge` / `toolrag`** — skill/tool retrieval so the prompt only carries the
  relevant tools.

## Latent risks (for IMPROVEMENTS.md)

- **R-LOOP-1 — Proxy enforcement is prompt-level on the common path.** The network
  *gate* is deterministic, but routing *all* tool traffic through the recording
  proxy for capture is prompt-enforced for non-gated tasks (`worker.go:312`). A
  disobedient or injected model can bypass capture (not scope — scope is still
  gated when the gate is on). See R-FIND-1.
- **R-LOOP-2 — No metrics/tracing backend.** Control and telemetry are rich in the
  DB/activity trace and `slog`, but there is no OpenTelemetry/Prometheus surface
  for latency, token-spend, gate-decision rates or loop stalls as time series. See
  `docs/research/IMPROVEMENTS.md`.
- **R-LOOP-3 — Worker concurrency vs single Postgres.** CI runs tests `-p 1`
  because package suites share one Postgres and otherwise delete each other's rows
  (`.github/workflows/ci.yml`); the production loop's N workers contend on the same
  DB. Worth documenting the concurrency/locking model explicitly and load-testing
  the delete-barrier/row-lock interaction.
