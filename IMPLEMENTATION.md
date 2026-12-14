# IMPLEMENTATION.md — Quick-Win Improvements (branch `davidcristianpetrea/QuickWins`)

Worker-implemented subset of `docs/research/IMPROVEMENTS.md`. Each item is one
commit. No live target names anywhere; public-repo-safe. `go.mod` is **not**
bumped and the module is **not** renamed (deliberate operator decision — see I-5).

## I-12 — English captions for the Russian calibration comments (`agent/triage.go`)
- The calibration comments are measurement provenance (thresholds, latency/recall
  figures, dates). They are kept **verbatim** and an English caption block is added
  immediately after each, so maintainers who do not read Russian can follow the
  reasoning without losing the original record.
- Blocks captioned: the duplicate-suppression threshold (`defaultTriageMinConfidence`),
  `triageMaxExisting`, `triageMaxSummaryChars`, `triageMaxStateChars`,
  `TriageHTTPTimeout` (incl. the inline note), and the 1 MiB `LimitReader` cap.
- **No code logic changed** — comments only.
- Translation confidence: high across all six blocks (standard technical Russian).
  Captions mark measurement figures, file names and dates as-is.

## I-11 — CI test for status / verification-status enums (`db/finding_enum_doc_test.go`)
- `findings.status` and `findings.verification_status` have no DB `CHECK` (by
  design, to allow additive values without migrations); the Go server-side
  whitelist is the only guard.
- Added a test that parses the **documented** value sets out of
  `docs/subsystems/finding-pipeline.md` and asserts they exactly match the Go
  whitelists (`db.ValidFindingStatus` / `db.ValidVerificationStatus`) built from the
  exported constants. A typo or drift on either side (doc or code) fails CI.
- Pure unit test — no Postgres needed.

## I-5 — README/code drift sync (docs only; module NOT renamed)
- **FP rule count.** README said "9-rule Deterministic FP Guard"; `agent/fp_guard.go`
  has **14** numbered rules. Synced README to 14 and added a drift test
  (`agent/readme_drift_test.go`) that counts the numbered rule comments in
  `fp_guard.go` and asserts the README number matches, so it can't silently drift.
- **Go version.** README badge said `Go-1.26`; `go.mod` says `go 1.26.11` (the source
  of truth). Reconciled the badge to `Go-1.26.11`. The same drift test asserts the
  README badge equals the `go` directive in `go.mod`. `go.mod` itself is unchanged.
  The local build toolchain (Go 1.27.5) is the build environment, not a repo version
  reference, so it is left alone.
- **Module identity.** NOT changed. `github.com/Autumn-27/artex` is kept. Renaming to
  a `goliath` path touches every import and is a deliberate identity decision for the
  operator. See recommendation in the worker report.

## I-10 — Opt-in `goal_met` verified-finding gate (default OFF)
- New global setting `goal_met_require_verified` (default **false** → current behavior
  preserved). When ON, the `goal_met` escape-hatch tool refuses to complete a task
  unless the task carries ≥1 finding with `verification_status=verified`, **or** an
  explicit operator override is set on the run.
- The legitimate non-finding completion path is preserved two ways: (a) per-goal
  `prove_goal` (which accepts an observed `tool_output` fact for non-HTTP goals) is
  left untouched; (b) the operator override waves a legitimate recon/non-finding task
  through.
- Wiring mirrors the existing `SetFindingTrafficBindingEnabled` hook pattern
  (`agent/goal_met_gate.go`, wired in `server/assembly.go` from a DB `GetBool`). The
  verified-finding count is an injectable callback (`ToolSet.countVerifiedFindings`),
  defaulting to `db.ExplorationStore.CountVerifiedFindings`. Count/DB errors **fail
  closed** (refuse) so a DB hiccup cannot wave through a premature or injected
  completion.
- Trace: `agent/untrusted_prompt.go:34` forbids *data-driven* `goal_met` in the
  prompt; the deterministic honoring point is `agent/tools.go` `goalMet()` (sets
  `ToolSet.GoalMet`, consumed by `server/engine.go` → `AbortGoalMet`). The gate is
  added there.
- Tests (`agent/goal_met_gate_test.go`) cover OFF (completes w/o finding), ON+no
  finding (refused), ON+override (completes), ON+verified finding (completes),
  ON+count-error (fail closed).

## I-15 — `docs/SECURITY-POSTURE.md` (docs only)
- Maps each known upstream-ARTEX concern (untrusted data boundary, pin-at-dial,
  scope gates, RCE-by-target class) to the specific Goliath control, each paired with
  its **residual gap** (honest, no overclaiming). Cross-links `SECURITY.md` (not
  duplicated). No live target names, no infra specifics.
