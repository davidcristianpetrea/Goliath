# IMPROVEMENTS.md — prioritized improvement roadmap for Goliath

> **Soundness inspection (2026-12-24):** full-codebase audit with ranked, verified findings: [`INSPECTION-2026-12.md`](INSPECTION-2026-12.md).
>
> **Polish refresh (2026-12-24):** a one-day BaaRai/ARTEX fork delta plus a
> robustness/foolproofing backlog (**PF-1+**, incl. a fail-open finding-gate fix
> and a `wget`/raw-request mutation-gate gap) lives in
> [`POLISH-2026-12.md`](POLISH-2026-12.md).
>
> **Refresh (2026-12-23):** a dated research refresh with a new backlog (**I-16+**),
> a BaaRai/ARTEX fork delta, and a comparable-projects update lives in
> [`RESEARCH-2026-12.md`](RESEARCH-2026-12.md). Several items below (I-1, I-3, I-4, I-5,
> I-6, I-8, I-10, I-11, I-12, I-15) are now DONE; the items here are otherwise unchanged.

> A decision-ready backlog. Each item: **problem → why it matters → proposed change
> → effort → risk**. Ranked by value/effort (P0 = do first). Effort is rough:
> S ≈ ≤1 day, M ≈ ≤1 week, L ≈ multi-week. Items fold in the latent risks found
> while documenting the code (tagged with their source, e.g. R-SCOPE-3) plus
> capability gaps from [LANDSCAPE.md](LANDSCAPE.md). File refs are `file:line`.
>
> **Scope of this doc:** recommendations only — no code was changed. Hard
> constraint honoured: no live target names anywhere.

## Priority summary

| ID | Title | Value | Effort | Priority |
|----|-------|:-----:|:------:|:--------:|
| I-1 | Default the network target gate ON for brief-created tasks | High | S | **P0** |
| I-2 | Make recording-proxy capture architecturally enforced, not prompt-enforced | High | M | **P0** |
| I-3 | Prefer host/CIDR block rules over URL rules from the bounty parser | High | S | **P0** |
| I-4 | Wire an FP-guard regression eval into CI | High | M | **P0** |
| I-5 | Fix README/code drift (FP rule count, Go version, module identity) | Med | S | **P1** |
| I-6 | Add observability: metrics + tracing (token spend, gate rates, stalls) | High | M | **P1** |
| I-7 | Deterministic templated recall floor (first-class Nuclei pass) | High | M | **P1** |
| I-8 | Pre-submission readiness check (policy/scope/duplicate), mirroring H1 | Med | M | **P1** |
| I-9 | Move non-public packages under `internal/` | Med | M | **P2** |
| I-10 | Bind `goal_met` to at least one verified finding (configurable) | Med | S | **P2** |
| I-11 | Belt-and-suspenders CHECK/test for status & verification enums | Low | S | **P2** |
| I-12 | Translate/caption the Russian calibration comments | Low | S | **P2** |
| I-13 | RAG knowledge base of exploit techniques | Med | L | **P3** |
| I-14 | Document & load-test worker concurrency vs single Postgres | Med | M | **P3** |
| I-15 | Security-posture doc: how Goliath hardens ARTEX's known issues | Med | S | **P3** |

---

## P0 — do first (high value, low/med effort)

### I-1 — Default the target gate ON for tasks created from a bounty brief
- **Problem.** `tasks.target_gate` defaults **off** (`db/tasks.go:180-181`, `:261`).
  A task created from a parsed bounty therefore has **no network-layer scope
  enforcement**; out-of-scope hosts are only caught at *finding* time
  (`agent/finding_gate.go`), not at connection time. (R-SCOPE-3, R-BOUNTY-2.)
- **Why it matters.** For an autonomous bounty platform, the costliest failure is
  touching an out-of-scope host at all — not merely reporting one. HackerOne's 2026
  Code of Conduct explicitly penalises unsafe/prohibited activity. The gate is the
  mechanism that prevents the touch; leaving it off defeats its purpose for the main
  use case.
- **Proposed change.** When a task is created from a bounty brief (the
  `parseBountyBrief` → create path), default `TargetGate=true` unless the operator
  opts out. Surface the choice in the create UI with a clear default-on.
- **Effort.** S (one option default + UI copy).
- **Risk.** More approval prompts for first contact with each host; mitigate by
  pre-seeding pins/exemptions from reviewed in-scope assets at creation, or batching
  the first-contact approvals. Low technical risk; it only *adds* a gate.

### I-2 — Make recording-proxy capture architecturally enforced on the common path
- **Problem.** For non-gated tasks, routing *all* tool traffic through the recording
  proxy (needed for evidence capture and L3 verification) is **prompt-enforced**: the
  worker prompt forbids `--noproxy`/unsetting `HTTP_PROXY` (`agent/worker.go:312`). A
  disobedient or prompt-injected model can bypass capture. (R-LOOP-1, R-FIND-1.)
- **Why it matters.** Evidence integrity is the product. The literature is explicit
  that prompt-level controls are insufficient alone (OWASP; arXiv 2503.18813). The
  gated dial path already proves deterministic enforcement is feasible here.
- **Proposed change.** Enforce proxy routing deterministically for shell/exec tools
  the way `PinnedDialer` enforces network scope: run tool subprocesses in a network
  namespace / with iptables redirect / a forced-proxy env the model cannot unset, so
  bypassing the proxy fails closed rather than silently skipping capture. At minimum,
  detect bypass attempts (no capture for an in-scope request) and mark the resulting
  finding `verification_status=blocked`.
- **Effort.** M (namespace/iptables plumbing in the exec tool; or a detection-only S
  first step).
- **Risk.** Namespace/iptables adds host-privilege complexity (already partly present
  for LXC). Start with detection + `blocked` status (low risk), then harden.

### I-3 — Emit host/CIDR block rules, not URL block rules, from the parser
- **Problem.** The network gate's `exact_url`/`fuzzy_url` rules are string-fragile —
  evaded by case, `%2F`, trailing slash, added query, `/./`, or a runtime-built URL
  (`intercept/target_gate.go:170-175`). The bounty parser can emit URL-kind
  out-of-scope entries that become exactly these weak rules. (R-SCOPE-1, R-BOUNTY-1.)
- **Why it matters.** A weak out-of-scope rule means the one thing operators most
  need enforced — "never touch *that* host" — is the easiest to slip past.
- **Proposed change.** In the brief→rule mapping, when an out-of-scope asset is (or
  contains) a host, derive a `exact_domain`/`fuzzy_domain`/`cidr` block rule from its
  hostname instead of (or in addition to) a URL rule. Add a UI validation warning when
  an operator hand-enters a URL block rule, suggesting the host form.
- **Effort.** S.
- **Risk.** A host rule is broader than a URL rule (blocks the whole host, not one
  path) — correct for *out-of-scope* semantics, but surface the broadening to the
  operator so an intentionally path-scoped exclusion isn't widened silently.

### I-4 — Wire an FP-guard regression eval into CI
- **Problem.** The FP guard's `score >= 45` threshold and every per-rule weight are
  hard-coded literals (`agent/fp_guard.go`), with no labelled-corpus regression test
  in CI. Tuning is blind, and rules can silently regress. (R-TRIAGE-1.)
- **Why it matters.** The FP guard is a primary quality control and a differentiator
  (LANDSCAPE). Competitors (XBOW's validator) lean on validation quality; Goliath
  should be able to prove its guard's precision/recall and defend changes to it.
- **Proposed change.** Build a labelled fixture corpus of findings (true/false
  positives) under `scripts/submission_review` / `scripts/benchmark` (both already
  exist), run `AssessFalsePositiveRisk` over it in CI, and assert precision/recall
  floors. This also makes weight/threshold changes data-driven.
- **Effort.** M (mostly corpus curation; the harness is small).
- **Risk.** Corpus must contain **zero live target names** (use synthetic/anonymised
  fixtures) — a hard constraint. Otherwise low risk.

---

## P1 — high value, moderate effort

### I-5 — Fix documentation/identity drift
- **Problem.** (a) `README.md` says "9-rule Deterministic FP Guard"; the code has
  ~14 (`agent/fp_guard.go`). (b) README badge says Go 1.26; `go.mod` says `go
  1.26.11`; the build toolchain note says Go 1.27.5. (c) Module path is
  `github.com/Autumn-27/artex` while the product is Goliath. (R-TRIAGE-2 + general.)
- **Why it matters.** Drift erodes trust in the docs and confuses contributors; the
  module/identity mismatch is awkward for an AGPL redistribution that advertises
  itself as a distinct project.
- **Proposed change.** Sync the README numbers to code (or make the FP rule list
  generated). Decide module identity deliberately: either keep `artex` (and document
  *why* — easier cherry-picks from surviving forks) or rename to a `goliath` module
  path (larger change, cleaner identity). Document the decision as an ADR.
- **Effort.** S for the README/version sync; M if renaming the module.
- **Risk.** A module rename touches every import; do it in one mechanical commit with
  CI green. The README sync is risk-free.

### I-6 — Add observability (metrics + tracing)
- **Problem.** No metrics/tracing backend: `grep` for `otel`/`prometheus` returns
  nothing; telemetry is the DB activity trace + `slog` (45 files). (R-LOOP-2.)
  PentAGI ships Langfuse tracing; this is table stakes for operating autonomous
  agents.
- **Why it matters.** You cannot tune what you cannot see: token spend per task,
  gate decision/approval rates, loop stalls, provider failover, FP-guard
  downgrade rates. Also essential for cost control (LLM agents burn tokens — a
  recurring theme across competitors).
- **Proposed change.** Add OpenTelemetry tracing around the agent loop
  (plan/execute/tool spans) and Prometheus metrics for: active LLM calls
  (`Engine.ActiveLLMCalls` already exists, `server/engine.go:449`), tokens/cost,
  gate allow/deny/approval counts, FP-guard downgrades, dedup suppressions, per-host
  egress. Expose `/metrics`; optional OTLP export.
- **Effort.** M.
- **Risk.** Keep metrics cardinality bounded (no per-target labels that could leak
  names). Ensure no live target identifiers enter metric labels or traces — a hard
  constraint.

### I-7 — Deterministic templated recall floor (first-class Nuclei pass)
- **Problem.** Goliath *ingests* `nuclei`/`bbot`/scan output
  (`agent/scan_ingest*.go`, `agent/bbot_ingest*.go`) but only when the agent chooses
  to run it. Strix and XBOW get cheap breadth from templated engines by default.
- **Why it matters.** LLM steps are expensive and have recall gaps; a templated sweep
  gives near-zero-cost coverage of known-issue classes and a baseline the agent can
  reason over, improving coverage-per-dollar (the dominant competitive axis).
- **Proposed change.** Add an optional, default-on **recon/recall phase** per task:
  run the installed templated tools (gated by the runtime tool inventory,
  `agent/tool_inventory.go`) through the egress governor and recording proxy, ingest
  results as facts/assets, then let the LLM loop prioritise. Respect the target gate
  for every request.
- **Effort.** M (orchestration + phase wiring; ingestion exists).
- **Risk.** Must honour scope gates and egress caps so a sweep can't go out of scope
  or hammer a host. Noise/FP volume rises — but the FP guard + verification gate
  already defend against that.

### I-8 — Pre-submission readiness check (policy / scope / duplicate)
- **Problem.** Goliath verifies findings but does not model per-program *submission
  eligibility* (signal requirements, "AI-assisted testing allowed?", scope match,
  duplicate-against-program) the way HackerOne's agentic validation now does.
- **Why it matters.** The platforms are actively penalising low-signal/unverified/
  out-of-scope AI submissions; a readiness gate protects the operator's standing and
  turns Goliath's discipline into an explicit, auditable report.
- **Proposed change.** After the finding pipeline, add a "submission readiness"
  report per finding: scope match (reuse `EvaluateAssetGate`), verification ≥ L3,
  dedup against known program reports, and the parsed deny-constraints
  (`server/bounty_parse.go:467`). Output a human-reviewable checklist; **never
  auto-submit** (that remains a human action — correctly).
- **Effort.** M.
- **Risk.** Low; it is additive and advisory.

---

## P2 — worthwhile, lower urgency

### I-9 — Move non-public packages under `internal/`
- **Problem.** No `internal/` directory; every root package
  (`intercept`, `agent`, `db`, …) is importable by any downstream of the module. For
  a security tool that is a needless API-surface/leak risk.
- **Change.** Move packages that are not a deliberate public API under `internal/`.
- **Effort.** M (import churn). **Risk.** Mechanical; do with CI green. Coordinate
  with the I-5 module-identity decision.

### I-10 — Bind `goal_met` to at least one verified finding (configurable)
- **Problem.** `goal_met` bypasses per-goal proof and is unbound by default
  (`docs/ARCHITECTURE.md` §3; R-FIND-3). The prompt forbids data-driven `goal_met`
  (`agent/untrusted_prompt.go:34`) but nothing enforces it deterministically.
- **Change.** A per-task/global setting requiring `goal_met` to carry ≥1 verified
  finding (or an operator override), making premature/injected completion impossible.
- **Effort.** S. **Risk.** Could over-constrain legitimate non-finding completions;
  make it opt-in and allow the non-HTTP `tool_output`-fact path.

### I-11 — Belt-and-suspenders validation for status/verification enums
- **Problem.** `findings.status` and `verification_status` have no DB `CHECK` (by
  design, for additive values); a server-whitelist bug is the only guard. (R-FIND-2.)
- **Change.** A CI test asserting the Go whitelists exactly match the documented
  value sets, so a typo/drift fails the build.
- **Effort.** S. **Risk.** None.

### I-12 — Make the Russian calibration comments accessible
- **Problem.** `agent/triage.go` carries substantial Russian-language measurement
  comments (`triage.go:35-83`, `:125-131`). Valuable provenance, but opaque to many
  maintainers. (R-TRIAGE-3 context.)
- **Change.** Add English captions alongside (keep the originals), or move the
  calibration notes into a `docs/` calibration record referenced from the code.
- **Effort.** S. **Risk.** None.

---

## P3 — strategic, larger

### I-13 — RAG knowledge base of exploit techniques
- **Problem.** `knowledge/` + `toolrag` retrieve skills/tools, but there is no
  retrieval corpus of exploitation techniques/writeups (cf. PentestAgent's RAG).
- **Change.** Add a curated, versioned technique corpus with retrieval into the
  planner/worker context; measure coverage uplift via the I-4/I-7 harness.
- **Effort.** L. **Risk.** Corpus curation + prompt-injection surface (treat corpus
  as trusted-but-reviewed; it must never contain live target data).

### I-14 — Document & load-test worker concurrency vs single Postgres
- **Problem.** CI runs tests `-p 1` because suites share one Postgres and delete each
  other's rows (`.github/workflows/ci.yml`); production runs N workers against the
  same DB. The delete-barrier/row-lock interaction under concurrency is undocumented.
  (R-LOOP-3.)
- **Change.** Document the concurrency/locking model; add a load test exercising N
  workers + delete barrier + steer under contention.
- **Effort.** M. **Risk.** May surface real contention bugs (that's the point).

### I-15 — Security-posture doc: how Goliath hardens ARTEX's known issues
- **Problem.** Press reports flag upstream ARTEX as RCE-able by its own targets and
  tie it to misuse. Goliath already hardens the relevant classes (untrusted boundary,
  pin-at-dial, scope gates) but does not say so in one place. (R-DOC-2.)
- **Change.** A short `docs/SECURITY-POSTURE.md` mapping each upstream concern to the
  Goliath control that addresses it, plus the residual gaps (I-2). Doubles as
  marketing and as an honest threat-model record. Note: `SECURITY.md` already exists —
  extend or cross-link it.
- **Effort.** S. **Risk.** None; be careful not to overclaim (pair each control with
  its residual gap).

---

## Appendix — latent-risk index (from Half-A documentation)

| Risk | Where found | Folded into |
|------|-------------|-------------|
| R-SCOPE-1 URL rules string-fragile | `scope-enforcement.md` | I-3 |
| R-SCOPE-2 two gates, divergent rule models | `scope-enforcement.md` | I-15 (operator note) |
| R-SCOPE-3 gate off by default | `scope-enforcement.md` | I-1 |
| R-TRIAGE-1 FP thresholds hard-coded, no eval | `triage-pipeline.md` | I-4 |
| R-TRIAGE-2 README 9 vs code 14 rules | `triage-pipeline.md` | I-5 |
| R-TRIAGE-3 dedup fail-open cost | `triage-pipeline.md` | I-4 (fingerprint pre-filter) |
| R-FIND-1 proxy capture prompt-enforced | `finding-pipeline.md` | I-2 |
| R-FIND-2 no CHECK on status enums | `finding-pipeline.md` | I-11 |
| R-FIND-3 `goal_met` unbound | `finding-pipeline.md` | I-10 |
| R-BOUNTY-1 out-of-scope URL kind | `bounty-scope-and-task-creation.md` | I-3 |
| R-BOUNTY-2 gate not auto-enabled from brief | `bounty-scope-and-task-creation.md` | I-1 |
| R-BOUNTY-3 finite TLD allow-list | `bounty-scope-and-task-creation.md` | (parser widen; minor) |
| R-LOOP-1 prompt-level proxy enforcement | `orchestration-agent-loop.md` | I-2 |
| R-LOOP-2 no metrics/tracing | `orchestration-agent-loop.md` | I-6 |
| R-LOOP-3 concurrency vs single PG | `orchestration-agent-loop.md` | I-14 |
