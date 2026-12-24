# Subsystem deep-dive: the finding pipeline

> Code-grounded with `file:line`. Covers how a candidate becomes a persisted,
> scope-checked, deduped, verified finding, and how evidence (captured traffic) is
> bound to it. The false-positive guard, dedup judge and verification gate are
> detailed in `triage-pipeline.md`; this doc is the end-to-end flow and the
> finding/report/retest data path.

## Actors and files

| Concern | File(s) |
|---------|---------|
| Tool entry (`report_finding`, `update_finding_report`, `bind_finding_traffic`) | `agent/finding_workflow.go`, `agent/tools.go` |
| Scope gate on registration | `agent/finding_gate.go` |
| Deterministic dedup fingerprint | `agent/finding_fingerprint.go` |
| LLM dedup judge | `agent/triage.go`, `agent/triage_llm.go` |
| FP guard | `agent/fp_guard.go` |
| Recording & persistence | `agent/finding_recorder.go`, `db/findings.go`, `db/finding_verification.go` |
| Verification state | `db/finding_verification.go` |
| Evidence/traffic binding | `traffic/evidence.go`, `db/finding_traffic.go`, `db/finding_traffic_archive.go`, `archivestore/` |
| Retests | `agent/retester.go`, `db/schema.sql:1220` (`finding_retests`) |

## The flow

1. **Agent calls `report_finding`.** The worker/report agent supplies name,
   `vulnclass`, severity, summary, evidence, and ideally `asset_ids` and traffic
   references (`db.RecordFindingInput`). Entry logic lives in
   `agent/finding_workflow.go` (tool schema and guidance notes, e.g.
   `finding_workflow.go:171-173`, `:259-260`).

2. **Scope gate (fail-closed).** `checkFindingScopeGate` (`finding_gate.go:16`)
   rejects a finding whose asset/host hits a block rule or falls outside the task's
   allow scope. Read errors reject rather than silently allow (see
   `scope-enforcement.md` §2).

3. **Deterministic FP guard.** `AssessFalsePositiveRisk` (`fp_guard.go:44`) scores
   the candidate; score ≥ 45 downgrades the verification status to `unverified`.

4. **Dedup.** Two layers: a deterministic fingerprint (`finding_fingerprint.go`)
   and the advisory decision-model/chat judge (`triage.go`). A confident duplicate
   suppresses registration and returns the existing `finding_id` so the agent can
   extend it with `update_finding_report` (which addresses the exploration **node
   id**, not the findings-table id — the two are tracked together deliberately,
   `triage.go:88-93`, `:397-401`).

5. **Persist.** The finding is written to `findings` (`db/findings.go`,
   `db/schema.sql:1188`) and anchored to an exploration node
   (`findings.node_id`). The write transaction (`RecordFindingTx`) holds the task
   row lock and is allowed **one blind INSERT** — it does not read notification
   channels or evaluate user filter rules, so a misconfigured webhook can never
   abort the finding write (`db/schema.sql:1515-1527`, the notification blast-radius
   note).

6. **Verification.** `SetFindingVerification` (`finding_verification.go:30`) records
   `verification_status` + `poe_level`. Reaching `verified` requires POE ≥ L3 **and**
   verbatim-matched `evidence_quotes` against bound proof traffic
   (`finding_workflow.go:260`).

7. **Evidence binding.** Captured request/response snapshots from the recording
   proxy are bound to the finding (`traffic/evidence.go`, `db/finding_traffic.go`);
   oversized bodies are archived out-of-row and referenced (`archivestore/`,
   `db/finding_traffic_archive.go`). A finding without bound traffic stays recorded
   and visible but cannot close a goal via `prove_goal` until verified traffic
   matching its asset host is bound (`finding_workflow.go:171`). Non-HTTP goals
   close via an observed `tool_output` fact instead.

8. **Goal completion.** `prove_goal` marks a goal met; the last met goal completes
   the task. `goal_met` is deliberately **unbound by default** because it bypasses
   per-goal proof (existing `docs/ARCHITECTURE.md` §3, step 8).

## Dispositions vs verification state (two separate axes)

- **`findings.status`** — human disposition: `pending / in_progress / confirmed /
  resolved / fixed / false_positive / ignored / duplicate / risk_accepted`
  (`db/schema.sql:1203-1205`). No DB `CHECK`; validated by a server-side whitelist.
- **`findings.verification_status`** — machine-checked: `verified / unverified /
  blocked / not_assessed / false_positive` (`finding_verification.go:11`).

Keeping them apart means a human can mark a finding `confirmed` while the machine
state records *how* it was proven, and dismissed findings are excluded from the
dedup pool by status without perturbing verification.

## Retests

Manual retests are **independent sessions** (`finding_retests`,
`db/schema.sql:1220`) with their own `conversation_id`, status
(`pending/running/completed/failed/stopped`) and `verdict`
(`reproduced/fixed/inconclusive`). The retest verdict is stored **separately** from
the original finding's disposition — a retest never silently rewrites history. The
retester role lives in `agent/retester.go`. This mirrors the "re-test every fix"
capability that commercial agents advertise (see `docs/research/LANDSCAPE.md`).

## Authorization-diff verification (I-18)

Most classes are proven by a single captured exchange at POE ≥ L3. The
access-control class (IDOR / broken object-level authorization) is different: its
proof is intrinsically a **comparison**, not a single capture. The `authzdiff/`
package (`authzdiff/verify.go`, `analyze.go`, `redact.go`, `adapters.go`) adds a
first-class verification primitive for it.

- **Input.** A captured request (from a finding's bound traffic) plus **two
  operator-provided identities** — two auth tokens / cookie sets, or
  authenticated-vs-anonymous. Identities reuse the existing operator/credential
  path (the sealed `task_credentials` vault, `db/task_credentials.go`); the
  primitive adds **no** secret store and **never persists** secondary credentials.
- **Replay.** Each identity's request is replayed **through the recording proxy**
  (`traffic.Replay`, `ProxyReplayer`) — the same capture path the retester uses —
  and only after the **target gate** approves the URL (`TargetGate` →
  `intercept.CheckTargets`). An out-of-scope, blocked or unpinned target is
  refused and never dialed. Only **safe methods** (GET/HEAD) are replayed by
  default: a state-changing method is refused unless the operator explicitly opts
  in, because `diff_identity` replays the captured request once per identity and a
  POST/PUT/PATCH/DELETE would change target state twice.
- **Compare.** `Analyze` compares what identity_a (the authorized identity) and
  identity_b (the second identity) each receive. The finding is **`corroborates`**
  when identity_b obtains substantially the **same successful protected resource**
  as identity_a (both 2xx with a matching decisive body — B reached A's resource,
  a real IDOR; this unifies the anonymous case: anonymous obtaining the resource
  corroborates). It is **`likely_false_positive`** (refuted) when identity_b is
  **denied or receives a materially different result** (401/403/404, or a
  different resource body) — access control is working. It is **`inconclusive`**
  when there is nothing to compare: identity_a itself did not obtain the resource,
  a replay was blocked, or a decisive body is empty. The equality decision
  compares the **full** field values; values are only shortened for display in the
  note.
- **Artifact & gate.** The result is a redacted **L3 artifact** bound to the
  finding, carrying **no** secondary credentials (identity secrets appear only as
  header names and are scrubbed from every field diff and trace, even if a target
  echoes a token back in a response body). It feeds the verification gate as
  **corroboration** by appending a redacted one-line signal to the finding's
  `verification_note` (`VerificationNoteSink`), reusing existing storage with no
  new table. It **never auto-submits** and **never** upgrades
  `verification_status` to `verified` on its own — the gate's other conditions
  (§6) still decide. A passive metric `goliath_authz_diff_total{result=…}`
  (`metrics/`, I-6) counts outcomes with no target/identity/credential labels.
- **Invoking it.** The primitive is callable from the **vulnerability-retest
  agent** as the `diff_identity` tool (`server/finding_authzdiff.go`), alongside
  `get_finding_retest_context` / `record_finding_retest_result`. Start a retest
  from the finding details, then have the agent call `diff_identity` with
  `identity_a` and `identity_b` set to **task-credential ids** (from
  `list_task_credentials`; one may be `"anonymous"`) and an optional `binding_id`
  for which captured exchange to replay. The finding is taken from the retest
  session, not from an argument; the replay runs under the session's target scope
  (unpinned targets are refused — pin first, then re-run). The tool auto-seeds and
  binds to the retest agent on startup, so no migration is needed.

## Reporting

`report/` renders findings to Markdown, CSV and JSON. `findings.report` holds a
detailed Markdown report, kept out of list APIs to avoid payload bloat
(`db/schema.sql:1215-1217`). **Goliath never auto-submits to a bug-bounty platform**
— the pipeline ends at a persisted, reportable finding; external submission is a
human action and out of scope for the agent (confirmed by the absence of any
HackerOne submission client in the tree).

## Latent risks (for IMPROVEMENTS.md)

- **R-FIND-1 — Evidence binding depends on proxy discipline.** If the agent
  bypasses the recording proxy (despite prompt prohibitions,
  `worker.go:312`), the finding cannot be L3-verified. There is no hard network
  enforcement that *all* tool traffic is proxied for non-gated tasks — it is
  prompt-enforced. The target-gate dial path proves this *can* be enforced
  deterministically; extending mandatory-proxy enforcement to the common path
  would make verification robust against a disobedient or injected model.
- **R-FIND-2 — `findings.status`/`verification_status` have no DB CHECK.** By
  design (to allow additive values without migrations), but it means a bug in the
  server whitelist is the only guard against an invalid status. Worth a
  belt-and-suspenders validation test in CI over the known value sets.
- **R-FIND-3 — Goal closes on last met goal; `goal_met` unbound.** The unbound
  `goal_met` escape hatch is powerful and, if ever exposed to injected data, could
  prematurely complete a task. The prompt forbids data-driven `goal_met`
  (`untrusted_prompt.go:34`), but there is no deterministic binding; consider a
  configurable requirement that `goal_met` carries at least one verified finding.
