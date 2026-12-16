# Wave-2 finding-quality — I-8 + I-4 (implementation notes)

Branch work for two improvements. Both are additive and safe for a public repo.
Nothing here submits a finding anywhere, discloses externally, or writes a live
target name.

## I-8 — Pre-submission readiness check (additive, advisory, NEVER auto-submits)

### What it is

A per-finding "submission readiness" report a human reads before deciding to
submit a finding to a bug-bounty program. It is served read-only at:

```
GET /api/exploration/findings/{id}/readiness
```

The response (`ReadinessReport`, JSON) carries, per finding: the four checks each
as `pass` / `warn` / `fail` with a reason (and a detail string where useful), an
`overall` status (the worst check), a single `recommendation`
(`submit` / `revise` / `drop`), and a `disclaimer` that states it never submits.

The endpoint **never mutates** a finding and **never submits** — it is a pure read
over existing pipeline signals plus the pure evaluator.

### The four checks (each reuses real pipeline code)

1. **Scope match** — `db.EvaluateAssetGate(blockRules, allowRules, …)`, the exact
   gate the finding scope gate (`agent.checkFindingScopeGate`) enforces at
   registration. Rules = global interception rules
   (`AssetStore.ListAssetInterceptRules`) ∪ task block rules, plus task allow
   rules (`AssetStore.TaskInterceptRulesSplit`). Candidates come from the
   finding's bound assets (`Asset.InterceptCandidates`, a new exported wrapper
   over the existing unexported `interceptCandidates`), falling back to http(s)
   URLs parsed out of Name+Summary+Evidence — the same fallback the scope gate
   uses. `fail` when the gate rejects; `warn` when no rules are configured (scope
   cannot be confirmed); `pass` otherwise. Reads fail **closed** (a rule-read
   error is a `fail`, never a silent allow), matching the scope gate.

2. **Verification level ≥ L3** — the finding's `poe_level` + `verification_status`
   (S1). `pass` when poe ≥ 3 **and** verified; `fail` when poe < 3 or
   `false_positive`; `warn` when poe ≥ 3 but not yet `verified`
   (unverified/blocked/not_assessed).

3. **Duplicate check** — `fail` if the finding is itself marked duplicate
   (status or report_state). Otherwise it pulls cross-task findings on the same
   assets via `ExplorationStore.FindingsSharingAssets` (the existing cross-task
   dedup pool, #473) and compares each to the target by the real deterministic
   `agent.FindingFingerprint` and by normalized vuln class: identical fingerprint
   → `fail` (exact duplicate elsewhere); same class on a shared asset → `warn`;
   nothing → `pass`. Cross-task is the gap the agent's own at-registration
   fingerprint dedup does not cover.

4. **Program deny constraints** — the task's persisted `deny` constraints
   (`ExplorationStore.ListConstraints`, kind `deny`), which is where
   `parseBountyBrief`'s `DenyConstraints` land after a brief is parsed. A
   deterministic matcher (`matchDenyConstraints`) maps each constraint string to a
   prohibited *class* using the same needle vocabulary `parseBountyBrief` emits
   (missing security headers, rate-limiting/brute-force, SPF/DKIM/DMARC,
   DoS, social engineering, clickjacking, self-XSS, automated-scanner-without-PoC,
   third-party service) and tests whether the finding is an instance of that
   class. A match → `fail` (likely ineligible). No recorded constraints → `warn`
   (eligibility unchecked). The matcher is conservative: a constraint class it
   does not recognise never produces a hit, so a novel program rule is surfaced to
   the human via the `warn`, not silently treated as satisfied.

Plus an advisory 5th signal, **false-positive risk**, surfaced only when the
deterministic FP guard (`agent.AssessFalsePositiveRisk`) returns a non-zero score,
so the human sees the same heuristic that gates verification. It is not one of the
four mandated checks and only ever `warn`s.

### Recommendation (the headline)

Derived from the checks so a human can triage a queue fast:

- **drop** — a hard ineligibility: scope `fail`, deny-constraint `fail`, or an
  exact-duplicate `fail`. Submitting is pointless or disallowed.
- **revise** — any remaining `warn`/`fail` (weak proof, a possible duplicate,
  unconfirmed scope, missing program rules): fixable or needs confirmation.
- **submit** — every check `pass`.

### Code layout

- `server/finding_readiness.go` — the pure evaluator (`evaluateFindingReadiness`,
  no I/O; unit-testable), the deny matcher, the HTTP handler
  (`findingReadiness`), and the DB-wiring that gathers signals
  (`buildReadinessReport` + `fill*`). Placed in `server` because the readiness
  logic reuses both `db` (gate, fingerprint inputs, constraints) and `agent`
  (`FindingFingerprint`, `AssessFalsePositiveRisk`); `agent` imports `db`, so this
  cross-cut can only live in a package above both.
- `db/asset_intercept_match.go` — new exported `Asset.InterceptCandidates()`
  wrapper so the readiness scope check can run the same gate without reaching
  into unexported state.
- `server/server.go` — one route registration.

### Tests

`server/finding_readiness_test.go` — exercises the pure evaluator (submit/revise/
drop for every check outcome) and the deny matcher, with all DB-resolved signals
passed in, so **no database is needed**. The DB-wiring (`buildReadinessReport`)
compiles and vets; it is exercised end-to-end by the server suite under CI's
Postgres.

### Design decisions / reasoning

- **Why `warn` for "no rules / no constraints" rather than `pass`?** A clean
  `pass` would tell a human "scope confirmed" when in fact nothing was checked.
  `warn` is the honest state: proceed, but the system could not confirm it.
- **Why reuse `EvaluateAssetGate` verbatim rather than re-deriving scope?** The
  readiness report must agree with what the pipeline actually enforces;
  re-implementing the gate would let the advisory and the enforcement drift.
- **Why cross-task dedup specifically?** The agent already fingerprint-dedups
  within a task at registration. The unaddressed duplicate risk is the *same*
  defect found by two independent tasks on a shared asset — exactly what
  `FindingsSharingAssets` was built to surface.
- **Scope of the UI:** the task asked to "surface it via an API/report the UI can
  show". The JSON `ReadinessReport` is that report; a web view can render the
  checks and recommendation directly. No frontend code was added to keep the
  change focused on the backend contract.

## I-4 — FP-guard regression eval in CI

### What it is

A labelled, synthetic corpus of findings run through the real
`agent.AssessFalsePositiveRisk`, with precision/recall floors asserted so the
FP-guard heuristics and their score weights (`agent/fp_guard.go`) cannot silently
regress.

- `scripts/benchmark/fp_guard_corpus/corpus.json` — 28 cases. Labels:
  - `fp` — an invalid finding the guard **should** downgrade (score ≥ 45).
  - `tp` — a real finding the guard **must not** downgrade (a false alarm here
    suppresses a real report — the most expensive error).
  - `weak` — a single-signal class the guard rates sub-threshold **by design**
    (score 30–44: noticed but not auto-downgraded, left for human/LLM review).
- `agent/fp_guard_regression_test.go` — runs the corpus. Detector positive class
  is `Downgrade == true`. Over `tp`/`fp` cases it computes precision and recall
  and asserts floors (**precision ≥ 0.95**, **recall ≥ 0.90**). `weak` cases are
  excluded from those rates and asserted separately to still carry a non-zero risk
  score and a reason, so a weight change that zeroes those heuristics also fails.
- `.github/workflows/ci.yml` — a dedicated `fp-guard-eval` job runs just this
  test (no Postgres; the test is pure and reads the committed corpus). The full
  `go test ./...` job runs it too.

### Current measured result

`precision=1.000 recall=1.000` over the 12 `tp` + 12 `fp` clear-cut cases
(tp=12, fp=0, fn=0, tn=12), with 4 `weak` cases noticed (score 30–40). The floors
sit below the observed values, so legitimate tightening (recall up) passes while a
regression (weights lowered, FPs slip through, or a real finding gets flagged)
fails.

### Why a third `weak` tier instead of forcing those 4 to downgrade

Four single-signal classes (outdated-version-banner, open-redirect-3xx-high,
generic-info-disclosure-high, rate-limit-high) score 30–40 — below the 45
downgrade threshold *by design*: the guard wants a corroborating signal before
auto-downgrading them. Labeling them "must downgrade" would misrepresent the
guard and bake in a contrived finding. The `weak` tier models the guard's real
three-tier behavior (downgrade / notice / ignore) faithfully and still catches a
regression that stops flagging them.

### Anonymisation

Zero live target names. Only `example.com` / `example.org` / `test.invalid`,
synthetic `@example.com` addresses, and reserved IP ranges (link-local
`169.254.169.254`, RFC 5737) appear — the standard placeholders for SSRF/redirect
targets. Verified by grepping added lines against the forbidden-name list: CLEAN.

## Verification run (local)

- `go build ./...` — green.
- `go vet ./server ./agent ./db` — clean.
- `gofmt -l` on all touched files — clean.
- `go test ./agent -run TestFPGuardRegressionCorpus -v` — PASS (precision 1.000,
  recall 1.000).
- `go test ./server -run 'Readiness|MatchDenyConstraints'` — PASS.
- `go test ./agent` (full package) — PASS (DB-free).
- The `server` and `db` suites need Postgres, which is **not available in this
  local worktree** (`ARTEX_PG_DSN` unset); their DB-backed tests fail to connect
  locally and run under CI's Postgres service. The new readiness tests are DB-free
  and pass in isolation.
- No DB migration was added, so the migration-count tests (`db/migrate_test.go`,
  `db/schema.sql`) are untouched.
