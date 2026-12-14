# Subsystem deep-dive: triage (false-positive guard, dedup, verification gates)

> Code-grounded with `file:line`. The triage story has three independent
> mechanisms that are often conflated: the **deterministic FP guard**, the
> **advisory dedup/FP LLM judge**, and the **fail-closed verification gate**.
> They differ in failure direction, which is the thing to get right.

| Mechanism | Code | Nature | Fails |
|-----------|------|--------|-------|
| Deterministic FP guard | `agent/fp_guard.go` | Pure, rule-based scoring | N/A (pure) |
| Dedup judge (decision model) | `agent/triage.go`, `agent/triage_llm.go` | **Advisory** LLM | **Open** (registers as before) |
| FP LLM review | `agent/triage_llm.go` | **Advisory** LLM | **Open** |
| Finding scope gate | `agent/finding_gate.go` | Deterministic | **Closed** (see scope doc) |
| Verification / quote gate | `db/finding_verification.go`, `agent/finding_workflow.go` | Deterministic | **Closed** (stays `unverified`) |

---

## 1. Deterministic FP guard (`agent/fp_guard.go`)

`AssessFalsePositiveRisk(FPGateInput) FPGateResult` (`fp_guard.go:44`) applies a
battery of deterministic heuristics to catch common scanner/LLM false positives
**before** a finding is marked verified. It is a pure function over the finding
metadata plus bound HTTP proof/baseline bodies (`FPGateInput`, `fp_guard.go:11`).

### Scoring model

Each rule that fires adds to a cumulative `score`. **Threshold: `score >= 45` →
`Downgrade = true` and `SuggestedStatus = "unverified"`** (`fp_guard.go:340-344`).

### The rules (as implemented — there are **14**, not 9)

> **Doc drift:** the top-level `README.md` advertises a "9-rule Deterministic FP
> Guard". The code now has **14** rules (`fp_guard.go:77-338`); the extra ones
> landed in commit *"fp-guard: add 4 deterministic FP heuristics"* and later.
> Flagged for IMPROVEMENTS (keep README in sync).

1. XSS claimed on a non-executable `Content-Type` (e.g. `application/json`) → +60
   (`fp_guard.go:119-122`).
2. Injection/access finding whose proof only shows 4xx/5xx error status → +45
   (`fp_guard.go:123-126`).
3. Proof HTTP 200 matches a generic soft-404 / SPA shell → +45
   (`fp_guard.go:127-130`).
4. High/Critical wildcard CORS **without** credentials → +45 (`fp_guard.go:131-134`).
5. Proof body identical to baseline capture (no behavioural delta) → +50
   (`fp_guard.go:139-160`).
6. XSS evidence quotes only HTML/Unicode-escaped, no executable trigger → +55
   (`fp_guard.go:164-180`).
7. Version/banner claim with POE level 1–2 (below L3) → +35 (`fp_guard.go:183-186`).
8. High/Critical on a missing security header → +45 (`fp_guard.go:189-192`).
9. XSS claimed but all responses carry a CSP header → +20 (`fp_guard.go:195-207`).
10. SSRF/open-redirect with only 3xx responses rated High/Critical → +35
    (`fp_guard.go:209-230`).
11. Generic info-disclosure at High/Critical without sensitive-data indicators →
    +30 (`fp_guard.go:233-238`).
12. Rate-limiting/brute-force at High/Critical → +40 (`fp_guard.go:241-245`).
13. CSRF on a Bearer-token-only endpoint (no cookie session) → +50
    (`fp_guard.go:256-272`). Browsers never auto-attach Bearer tokens.
14. SSRF resting on a third-party link-preview/embed error without internal
    response data → +50 (`fp_guard.go:277-295`).
15. IDOR/access proof bodies byte-identical across different object references
    (shared placeholder, not per-object data) → +45 (`fp_guard.go:301-314`).
16. DNS/email hygiene (SPF/DKIM/DMARC/DNSSEC/CAA) rated High/Critical without a
    concrete spoofing exploit → +45 (`fp_guard.go:316-328`). Subdomain takeover
    deliberately excluded.
17. Self-XSS (victim pastes into own console) → +55 (`fp_guard.go:330-338`).

(The numbering above exceeds "14 code comments" because some comment-numbered
blocks contain more than one scored branch; the point is the breadth. Count the
`score +=` sites as the source of truth.)

**Design strength:** this is *deterministic* defence in depth — it costs no tokens,
cannot be prompt-injected, and runs before the LLM judge. This aligns with the
academic consensus that deterministic enforcement outside the model beats
in-prompt defences (see `docs/research/LANDSCAPE.md`).

---

## 2. Dedup via a decision model (`agent/triage.go`)

When a finding is registered, Goliath asks a **decision model** (a closed-list
classifier, the llama.cpp `/v1/systemone` contract) whether the candidate is a
duplicate of an already-registered finding.

- **Advisory by construction** (`triage.go:32-33`): *every failure path falls back
  to today's behaviour, and only a confident answer changes an outcome.* A
  client error, timeout, bad JSON, or unknown-id answer → **fail open**, finding
  registers as before (`triage.go:393-396`, `parseDuplicateAnswer`,
  `triage.go:246-275`).
- **Suppression threshold:** `defaultTriageMinConfidence = 0.5`
  (`triage.go:42`), tunable via `SetTriageMinConfidence` (`triage.go:54`). A
  duplicate verdict suppresses registration only if
  `DuplicateOf > 0 && Confidence >= threshold` (`triageDuplicateHit`,
  `triage.go:239-241`). On suppression the agent gets the existing `finding_id`
  back so it can *extend* that finding via `update_finding_report`
  (`triage.go:88-93`).
- **Two implementations of `TriageClient`:**
  - `SystemOneClient` (`triage.go:118`) — the decision-model endpoint. Timeout
    `TriageHTTPTimeout = 20s` (`triage.go:131`), response read capped at 1 MiB
    (`triage.go:179`).
  - `ChatTriageClient` (`agent/triage_llm.go:17`) — the **universal** client over
    any standard chat-completions endpoint, so dedup works without a dedicated
    decision model. It also provides `EvaluateFalsePositive`
    (`triage_llm.go:89`), the live LLM FP judge across proof bodies.

### Candidate selection (the fail-closed *gate*, recently repaired)

The dedup pool is built carefully so a **valid** finding is never suppressed as a
duplicate of a **dead** one:

- **Cross-task dedup by shared assets** (`triage.go:358-373`): findings from
  independently-created tasks on the same assets are pulled in via
  `FindingsSharingAssets`, because they are exactly the duplicates a human merges,
  yet `task_relations` only links *spawned* tasks.
- **Drop dismissed findings** (`dropDismissedFindings`, `triage.go:428`): findings
  with status `false_positive` / `ignored` / `duplicate` are removed from the pool
  so a new valid finding is never matched against a dead one. This reads the
  authoritative `findings.status` via `FindingDedupMetadata` — the same source the
  deterministic fingerprint path uses, so the two dedup paths agree by
  construction. **Fails open** (keeps all nodes) on a metadata error
  (`triage.go:438-441`), with a belt-and-suspenders second check against the
  status mirrored into the node payload (`triage.go:470-475`).
- **Relevance ranking** (`triageRelevant`, `triage.go:502`): candidates are ranked
  by same-vuln-class, overlapping endpoint tokens, and shared-asset membership,
  then newest — not a flat "newest N", which drops the true partner on a wide
  graph. Capped at `triageMaxExisting = 10` (`triage.go:72`).
- Request budget is bounded: summaries capped at 400 chars
  (`triageMaxSummaryChars`, `triage.go:78`), whole state at 6000 chars
  (`triage.go:83`), truncation rune-safe (`cutRunes`, `triage.go:288`) so CJK /
  Cyrillic summaries are not corrupted into U+FFFD.

> **Observation:** `triage.go` carries a large body of **Russian-language**
> calibration comments (e.g. `triage.go:35-41`, `66-83`, `125-131`) recording the
> measurements behind each constant. They are valuable provenance but reduce
> accessibility for non-Russian-reading maintainers; noted for IMPROVEMENTS.

---

## 3. The verification / quote gate (fail-closed)

A finding's **machine-checked verification state** (`db/finding_verification.go`)
is kept apart from its human disposition `status`.

- States: `verified | unverified | blocked | not_assessed | false_positive`
  (`finding_verification.go:11-16`). Stored in `findings.verification_status`
  (default `unverified`) plus `findings.poe_level` (`db/schema.sql:1255-1257`).
- **POE levels 0–4** (`finding_workflow.go:260`): L1 = error/timing/response
  variation; L2 = structural manipulation (boolean/UNION/parser diff); L3 = actual
  data extracted; L4 = critical impact (admin creds / code exec). **L3 is the
  minimum for a verified finding.** `SetFindingVerification` rejects `poe` outside
  0–4 (`finding_verification.go:34`).
- **Verbatim quote check (the teeth):** `evidence_quotes` must be exact lines
  copied from a bound proof/verification response body; *"the server checks each
  quote verbatim after whitespace normalization"* (`finding_workflow.go:260`). If
  the agent cannot quote the proof, it is told to omit the quotes — the finding
  then **stays unverified, which is acceptable** — and explicitly **not** to raise
  `poe_level` to get a verified status. This makes "verified" unforgeable by the
  model: it must point at bytes that actually exist in captured traffic.
- **Proxy-capture coupling:** findings are only L3-verifiable if the PoC traffic
  went through the recording proxy. The worker prompt forbids `--noproxy` /
  unsetting `HTTP_PROXY` on in-scope requests precisely because bypassing the proxy
  *"causes your findings to fail automatic L3 proof verification"*
  (`agent/worker.go:312`).

---

## How the three fit together on one `report_finding`

1. **Finding scope gate** (`finding_gate.go`) — fail-closed: out-of-scope/blocked
   host → reject outright.
2. **Deterministic FP guard** (`fp_guard.go`) — score ≥ 45 → downgrade to
   unverified.
3. **Dedup judge** (`triage.go`) — confident duplicate → suppress, return existing
   id to extend.
4. **Verification gate** — only reaches `verified` with POE ≥ L3 **and**
   verbatim-matched quotes against bound traffic.

The net effect: deterministic checks are authoritative and fail safe; the LLM is
only ever allowed to *downgrade* confidence or *suggest* a merge, never to mint a
verified finding or move a host into scope.

## Latent risks (for IMPROVEMENTS.md)

- **R-TRIAGE-1 — FP-guard thresholds are hard-coded.** The `score >= 45` cutoff
  and every per-rule weight are literals (`fp_guard.go`). There is no eval
  harness wired into CI that regression-tests the guard against a labelled corpus,
  so weight tuning is blind. (`scripts/submission_review` and `scripts/benchmark`
  exist — connecting them to the FP guard would help.)
- **R-TRIAGE-2 — README/code drift on rule count** (9 vs 14).
- **R-TRIAGE-3 — Dedup is fail-open everywhere.** Correct for *not losing*
  findings, but it means a mis-registered duplicate costs human triage time. A
  cheap deterministic fingerprint pre-filter (there is a
  `finding_fingerprint.go`) already exists; ensuring it always runs before the LLM
  judge bounds the cost.
