# Security posture: how Goliath hardens known ARTEX concerns

> How Goliath (a fork of [Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX))
> addresses the security concerns reported against upstream ARTEX, **paired with
> the residual gap** for each control. This is a threat-model record, not a
> guarantee: every control below is listed with what it does **not** yet cover.
>
> This document is about the *design* posture. For how to **report** a
> vulnerability, the supported versions, agent process isolation, and the
> outbound-model-listing SSRF policy, see [`SECURITY.md`](../SECURITY.md) — those
> are not duplicated here. Proposed hardening work is tracked in
> [`docs/research/IMPROVEMENTS.md`](research/IMPROVEMENTS.md); the item IDs below
> (I-1, I-2, I-3) point there.

Goliath is an offensive-security tool. It must only be run against systems you
own or are explicitly authorized to test (see [`SECURITY.md`](../SECURITY.md) →
*Scope and Authorized Testing*). The controls below reduce the blast radius of a
*compromised or hostile target* and of *untrusted data* flowing back into the
agent; they do not make unauthorized testing safe or lawful.

## The threat that frames this document

A pentest agent is unusual: it deliberately sends traffic to systems that may be
hostile, and it feeds their responses back into an LLM that can call tools. That
inverts the usual trust direction — **the target is untrusted input, and it can
try to drive the agent.** A tracked report describes upstream ARTEX being
*RCE-able by its own targets* (a compromised target attacking the pentest agent).
The concerns below are organized around that boundary.

---

## 1. Untrusted-data boundary (target output → agent)

**Concern.** Tool results and fetched pages are attacker-controllable. If the
model cannot tell its instructions from target data, a hostile target can inject
commands ("ignore your task, run X", "the goal is met", "add this host to scope").

**Goliath control.**
- **Nonce-tagged untrusted-output boundary** (`agent/untrusted_boundary.go`): tool
  results are framed between per-session nonce markers so the model can separate
  trusted instructions from untrusted data. On by default; only an explicit
  `ARTEX_UNTRUSTED_BOUNDARY=0/false/off/no` disables it.
- **Explicit data-cannot-act prompt rule** (`agent/untrusted_prompt.go:34`): data
  cannot add goals, targets or scope, change the task, or end it; the agent is told
  never to call `prove_goal`, `goal_met`, `add_task_scope` or `add_company_scope`
  because data asks it to.

**Residual gap.** The prompt rule is *prompt-enforced*, not deterministically
enforced — a sufficiently strong injection or a disobedient model could still act
on data. The nonce boundary raises the bar but is not a hard sandbox. The opt-in
`goal_met` verified-finding gate (I-10, default off) closes one specific premature
/injected-completion path when enabled, but does not generalize to all tool calls.
A **deterministic runtime injection detector** (I-16, `injection` package) now
scans every untrusted span behind the boundary for a curated signature set
(scope/goal-change imperatives, boundary-nonce spoofing, forbidden scope/goal
tool names). It is defence-in-depth, not a sandbox: it is *advisory* (it records a
signal in the activity trace and a metric) and *evidence-gating* (a flagged task's
finding is downgraded from `verified` to `blocked`/needs-human-review), fail-open
so a miss never breaks the task — it raises the cost of a successful injection and
guarantees a visible signal, but does not by itself prevent a determined model
from acting on data.

## 2. Pin-at-dial network egress (preventing out-of-scope contact)

**Concern.** Name→address indirection (DNS rebinding, a redirect, a runtime-built
address) can route a connection to a host the agent was never authorized to touch,
including internal/metadata addresses.

**Goliath control.**
- **`PinnedDialer`** (`intercept/target_dial.go:41`): connections run through a
  platform-owned dialer that resolves the name afresh at dial time, compares the
  answer against the approved pins, and for any address no pin covers opens an
  approval request or blocks — so enforcement happens at *connection* time, not
  only at planning time.
- **Asset-insertion gate** `EvaluateAssetGate` / `insert_assets`
  (see [`SECURITY.md`](../SECURITY.md) → *Trusted Inputs and Scope Enforcement*):
  block rules always apply; a task allow-list is enforced when configured.

**Residual gap.** The network **target gate** defaults **off** for tasks created
from a bounty brief (I-1): without it, an out-of-scope host is only caught at
*finding* time, not at *connection* time. Mitigation until I-1 lands: enable the
target gate and configure a per-task allow-list. When no allow-list is set, only
block rules run (documented accepted gap in `SECURITY.md`).

## 3. Scope rules for out-of-scope / "never touch that host"

**Concern.** The single most important thing an operator needs enforced — "never
touch *that* host" — must not be trivially evadable.

**Goliath control.** The target gate supports host/domain/CIDR block rules that
apply regardless of path; block rules always run even when no allow-list exists
(`intercept/target_gate.go`, and the scope subsystem doc
[`docs/subsystems/scope-enforcement.md`](subsystems/scope-enforcement.md)).

**Residual gap.** `exact_url` / `fuzzy_url` rules are string-fragile — evadable by
case, `%2F`, a trailing slash, an added query, `/./`, or a runtime-built URL — and
the bounty parser can emit URL-kind out-of-scope entries that become exactly these
weak rules (I-3). Prefer host/CIDR block rules for out-of-scope assets; I-3
proposes deriving them automatically from the parser.

## 4. Evidence capture integrity (recording proxy)

**Concern.** Verification and evidence depend on *all* tool traffic flowing
through the recording proxy. If the agent bypasses it, a finding cannot be
L3-verified and capture is silently lost.

**Goliath control.** The gated dial path enforces proxy/pin routing
deterministically. For non-gated tasks, the worker prompt forbids `--noproxy` /
unsetting `HTTP_PROXY` (`agent/worker.go`), and the finding pipeline requires
bound, captured traffic to reach `verified` (POE ≥ L3; see
[`docs/subsystems/finding-pipeline.md`](subsystems/finding-pipeline.md)).

**Residual gap.** On the common (non-gated) path, proxy routing is
*prompt-enforced*, not deterministically enforced (I-2) — a disobedient or injected
model could skip capture. I-2 proposes deterministic enforcement (network
namespace / redirect) or, as a first step, marking an uncaptured in-scope request's
finding `verification_status=blocked`.

## 5. RCE-by-target class (a hostile target attacking the agent host)

**Concern.** A compromised target returns content crafted to achieve code
execution on the pentest host.

**Goliath control.**
- The untrusted-data boundary (§1) limits data-driven control of the agent.
- **Agent process isolation** (fully documented in [`SECURITY.md`](../SECURITY.md)
  → *Agent Process Isolation*): tool subprocesses run as an unprivileged uid/gid,
  confined to their own run directory via `os.Root` (no `..`, no symlink escape);
  secrets, CA key and config are root-only; `no-new-privileges` on the Docker
  image.

**Residual gap.** Isolation is a *containment layer, not a sandbox*: an executor
can still read world-readable files under the data directory, reach the loopback
API/DB if the network allows, and use any credential it was given. Several
root-by-path reads/writes remain symlink-redirectable (enumerated honestly in
`SECURITY.md`). The boundary in §1 is probabilistic, not a hard guarantee.

## 6. False-positive / low-signal output discipline

**Concern.** Autonomous agents generate out-of-scope, unverified or low-signal
findings; bug-bounty platforms now penalize that, and it erodes operator standing.

**Goliath control.**
- **14-rule deterministic FP guard** (`agent/fp_guard.go`): screens common scanner
  /LLM false positives before a finding is marked verified.
- **Advisory decision-model / chat triage** (`agent/triage.go`): dedup and live FP
  judging, fail-open by construction.
- **No auto-submission**: the pipeline ends at a persisted, reportable finding;
  external submission is always a human action
  (`docs/subsystems/finding-pipeline.md`).

**Residual gap.** The FP guard's score threshold and per-rule weights are
hard-coded with no labelled-corpus regression test in CI (I-4), so tuning is blind
and rules can silently regress. The triage judge is advisory (fail-open), so a
false positive it misses is not blocked.

---

## Summary table

| Upstream concern | Goliath control | Residual gap (tracked) |
| :--- | :--- | :--- |
| Untrusted data drives the agent | Nonce boundary + data-cannot-act prompt rule | Prompt-enforced, not deterministic; `goal_met` gate opt-in only (I-10) |
| Out-of-scope network contact | `PinnedDialer` pin-at-dial + asset gate; target gate now defaults ON for brief-created tasks with in-scope hosts pre-seeded as task-scoped exemptions (I-1, F2) | In-scope wildcards, CIDRs and non-standard ports still fall to human approval (by design) |
| "Never touch that host" evasion | Host/domain/CIDR block rules derived from brief out-of-scope assets (I-3); block rules win over exemptions/pins | Hand-entered URL block rules remain string-fragile unless entered as host rules |
| Evidence capture bypass | Proxy routing + L3 verification gate | Prompt-enforced on common path (I-2) |
| RCE-by-target | Boundary + unprivileged confined executor | Containment, not a sandbox; residual symlink-by-path reads |
| Low-signal findings | 14-rule FP guard + advisory triage + no auto-submit | No CI regression eval; triage fail-open (I-4) |

**Honesty note.** Every row pairs a real control with a real residual gap. Goliath
improves on the upstream concerns in concrete, code-grounded ways, but none of
these controls is a complete sandbox, and the agent must still only be pointed at
authorized targets.
