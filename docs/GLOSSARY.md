# GLOSSARY.md — Goliath terms

Project-specific terms, with the code that defines them. General security terms
(XSS, SSRF, IDOR, CSRF, etc.) are omitted except where Goliath gives them a
specific operational meaning.

- **Goliath** — the project: an AGPL-3.0 Go fork of
  [Autumn-27/ARTEX](https://github.com/Autumn-27/artex) reworked into a
  self-hosted autonomous penetration-testing platform. LXC-native, local-LLM
  ready, evidence-verified. (`README.md`.) **Note:** the Go module path is still
  `github.com/Autumn-27/artex` (`go.mod:1`); upstream names appear throughout the
  codebase.

- **ARTEX** — the upstream project Goliath forks (`github.com/Autumn-27/artex`).

- **Norma** — the upstream agent harness (`github.com/Autumn-27/norma`) providing
  the LLM tool-use loop, hook registry (`PreToolUse`/`PostToolUse`/`Stop`), and the
  untrusted-output boundary.

- **Asset graph** — the "what exists?" graph (`companies`, `assets`,
  `company_scope`, `task_scope`). Global and shared across tasks.

- **Exploration graph** — the "what was tried, with what result and why?" graph
  (`explorations`, `exploration_nodes`, `exploration_edges`, `activity`). Per-task.

- **Origin fact** — the root `exploration_nodes` row (`state='origin'`) holding a
  task's description + goal; all goals/intents/findings descend from it
  (`db/tasks.go:204`).

- **Intent** — a planned unit of work emitted by the planner; each is an
  exploration node, so it is auditable (`agent/planner.go`, `addOneIntent`).

- **Goal / `prove_goal` / `goal_met`** — a task objective (goal node). `prove_goal`
  marks a goal met with proof; the last met goal completes the task. `goal_met`
  bypasses per-goal proof and is unbound by default (`docs/ARCHITECTURE.md` §3).

- **`task_scope`** — a task's **range boundary**: the filter basis for asset
  queries. Read by the agent/tool layer; **not** read by the network target gate
  (`db/schema.sql:766`; `agent/tools.go:291-298`).

- **Target gate** — the opt-in network-layer scope enforcer
  (`intercept/target_gate.go`). Reads block rules + pins + exemptions; ignores
  allow rules and `task_scope`. Per-task (`tasks.target_gate`, default off).

- **Pin / `target_pins`** — a `(host, port)` a **human** approved, with the
  addresses captured at approval time. The only writer is the decide endpoint
  (`db/target_pins.go:393`). **Name-only pin** — a pin that covers the host name
  only (no IP binding), used when an upstream proxy chooses the outbound address
  (`name_only_effective`).

- **Pin-at-dial** — the second, independent scope check performed by
  `PinnedDialer` at connection time: re-resolve the name, compare against pins,
  connect only to compared addresses (`intercept/target_dial.go:17-26`). ADR-002.

- **Exemption** — a host allowed to bypass approval without a pin
  (`settings.target_gate_exempt_hosts`). **Derived** = from config (never
  resolved); **stored** = operator list, applies only if it still *holds*
  (`exemptionHolds`, `intercept/target_gate.go:386`). A **void** exemption is not a
  block — the target proceeds and needs a pin/approval.

- **Asset intercept rule** — a block (global `asset_intercept_rules`) or
  block/allow (per-task `task_intercept_rules`) rule over domains/IPs/URLs/CIDRs
  (`db/asset_intercept_match.go`).

- **Block rule / allow rule** — block forbids testing a target (absolute); allow
  whitelists. The network gate uses block only; the finding gate and asset-ingest
  use block-then-allow (`db/asset_intercept_match.go:199`, `EvaluateAssetGate`).

- **Finding scope gate** — the fail-closed check on `report_finding`
  (`agent/finding_gate.go`): rejects findings against blocked/out-of-scope hosts.

- **FP guard** — the deterministic false-positive scorer
  (`agent/fp_guard.go`, `AssessFalsePositiveRisk`). Score ≥ 45 → downgrade to
  `unverified`.

- **Triage / dedup** — advisory LLM judgement of whether a new finding duplicates an
  existing one (`agent/triage.go`). Fail-open; threshold 0.5.

- **SystemOne / decision model** — a closed-list classifier endpoint
  (`/v1/systemone`) that answers a dedup question with probabilities and no text
  (`agent/triage.go:118`, `SystemOneClient`).

- **`ChatTriageClient`** — the universal dedup/FP judge over any chat-completions
  endpoint (`agent/triage_llm.go:17`).

- **POE level (Proof-of-Exploit, 0–4)** — machine-declared strength of proof. L1
  error/timing; L2 structural manipulation; L3 data extracted; L4 critical impact.
  **L3 is the minimum for a `verified` finding** (`agent/finding_workflow.go:260`).

- **`verification_status`** — machine-checked finding state (`verified /
  unverified / blocked / not_assessed / false_positive`,
  `db/finding_verification.go`), separate from the human `status`.

- **Evidence quote** — an exact line copied from bound proof traffic; the server
  checks each quote **verbatim** (after whitespace normalisation) before allowing
  `verified` (`agent/finding_workflow.go:260`).

- **Recording proxy** — the MITM proxy (`traffic/`, built on `go-mitmproxy`) that
  captures all HTTP(S) traffic for evidence; agents must not bypass it on in-scope
  requests (`agent/worker.go:312`).

- **Egress governor / noise profile** — per-host token bucket, jitter, concurrency
  caps, 429/503 backoff (`egress/`, `agent/noise_profile.go`).

- **Untrusted-output boundary** — per-run nonce framing around tool results so the
  model distinguishes data from instructions (`agent/untrusted_boundary.go`).
  ADR-001. Disable with `ARTEX_UNTRUSTED_BOUNDARY=0`.

- **Side question** — a mid-run operator Q&A that suspends an intent until answered
  (`sidequestion/`, `db/schema.sql:1312`).

- **Coverage / coverage ledger** — asset-coverage accounting ("what fraction of
  assets have been tested"); an optional per-task feature (`coverage_enabled`).

- **LLM pool** — provider rotation/failover with 0-based ascending priority (0 =
  highest), circuit breaker, usage capture (`llmpool/`, `llmrec/`).

- **RSI (Recursive Self-Improvement)** — measurement + shadow-memory only; no
  automatic adoption of harness/prompt edits. Governed by the Loop C contract
  (`RSI.md`): immutable surfaces (gates, scope/auth checks, prompt-injection
  defences, tool allowlists) are never in any search space.

- **Target scope / `TargetScope`** — the per-session scope object carried in request
  context that the gate and dialer read (`intercept/target.go`, `target_dial.go`).

- **Target kinds** — `domain | ip | cidr` (`intercept/target.go:14-16`).

- **Steer / steerBox** — a queued planner course-correction drained by the worker's
  `PreToolUse` hook before the next tool call, re-planning without killing the run
  (`server/engine.go:560`).

- **Delete barrier** — the atomic mechanism that stops new task-owned writes and
  cancels the task once writers drain (`server/engine.go:197`).

- **`goliath-ctl`** — the LXC/systemd management CLI (`status`, `logs`,
  `setup-token`, `doctor`, `backup`; `README.md`, `scripts/lxc-install.sh`).
