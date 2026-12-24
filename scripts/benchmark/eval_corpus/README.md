# Evaluation corpus (I-19)

- `manifest.json`: the starter corpus, read by `../eval_harness.py`.
- `samples/`: hand-written run records that show the schema and let the report be
  tried offline. They are **not measurements**.

The corpus is a local, self-owned, deliberately vulnerable app set. **Never add a
live target.** Hosts must be loopback, RFC 1918 or RFC 5737 IP literals, and
`program` must be a `t1`..`t8` placeholder; `python3 ../eval_harness.py validate`
enforces both. Bump `version` whenever apps, vulns or decoys change.

Field definitions and methodology:
[`docs/research/EVAL-HARNESS-2026-12.md`](../../../docs/research/EVAL-HARNESS-2026-12.md).
