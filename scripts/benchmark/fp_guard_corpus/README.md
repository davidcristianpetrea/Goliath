# FP-guard regression corpus (I-4)

A labelled, **synthetic and anonymised** corpus of findings used to pin the
behaviour of the deterministic false-positive guard (`agent.AssessFalsePositiveRisk`
in `agent/fp_guard.go`), so its heuristics and score weights cannot silently
regress.

## Files

- `corpus.json` — the labelled cases.

## Consumer

`agent/fp_guard_regression_test.go` reads `corpus.json`, runs each case through
`AssessFalsePositiveRisk`, and asserts precision/recall floors. It runs in the
normal `go test ./...` suite and in the dedicated `fp-guard-eval` CI job (no
database needed — the test is pure).

## Labels

The detector's positive class is "flagged as a false positive"
(`FPGateResult.Downgrade == true`, i.e. score ≥ 45).

| label  | meaning                                                                 | assertion                                   |
|--------|-------------------------------------------------------------------------|---------------------------------------------|
| `fp`   | invalid finding the guard **should** downgrade                          | counts toward precision/recall as a positive |
| `tp`   | real finding the guard **must not** downgrade                           | downgrading it is a false alarm → test fails |
| `weak` | single-signal class rated sub-threshold **by design** (score 30–44)     | must still carry score > 0 and a reason      |

Floors: precision ≥ 0.95, recall ≥ 0.90 (see the test constants). They sit below
the current observed 1.000 / 1.000 so tightening passes and regressions fail.

## Anonymisation rule (non-negotiable)

**Zero live target names.** Use only `example.com`, `example.org`, `test.invalid`,
synthetic `@example.com` addresses, and reserved IP ranges (link-local
`169.254.169.254`, RFC 5737 `192.0.2.0/24`). This corpus lives in a public repo.

## Adding a case

Add an object to `cases` with a unique `id`, a `label`, a short `note`, and any of
the `AssessFalsePositiveRisk` input fields (`name`, `vuln_class`, `severity`,
`summary`, `evidence`, `poe_level`, `quotes`, `proof_bodies`, `baseline_bodies`).
Keep every host/IP/email synthetic. Prefer a realistic shape over an extreme one,
so the corpus reflects findings the guard actually sees.
