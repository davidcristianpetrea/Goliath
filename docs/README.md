# Goliath documentation

Internal, code-grounded documentation for Goliath (an AGPL-3.0 Go fork of
[Autumn-27/ARTEX](https://github.com/Autumn-27/artex) built into a self-hosted
autonomous penetration-testing platform). Every claim cites `file:line`.

## Start here

- **[ARCHITECTURE.md](ARCHITECTURE.md)** — system overview, package map,
  end-to-end flow, trust boundaries, ADRs, deployment model.
- **[DATA-MODEL.md](DATA-MODEL.md)** — the database schema (ground truth:
  `db/schema.sql`): tables, columns, relationships.
- **[GLOSSARY.md](GLOSSARY.md)** — project terms.

## Subsystem deep-dives

- **[subsystems/scope-enforcement.md](subsystems/scope-enforcement.md)** — the
  honest two-layer scope model: the network target gate (block rules + human pins +
  exemptions; *not* `task_scope`, *not* allow rules) vs the finding scope gate
  (block + allow) vs the `task_scope` agent layer.
- **[subsystems/triage-pipeline.md](subsystems/triage-pipeline.md)** — deterministic
  FP guard, advisory dedup/FP LLM judge, fail-closed verification/quote gate.
- **[subsystems/finding-pipeline.md](subsystems/finding-pipeline.md)** — goal →
  scope-checked, deduped, verified finding with bound evidence; retests.
- **[subsystems/bounty-scope-and-task-creation.md](subsystems/bounty-scope-and-task-creation.md)**
  — brief → `ParsedBounty` → `task_scope` + `task_intercept_rules`.
- **[subsystems/orchestration-agent-loop.md](subsystems/orchestration-agent-loop.md)**
  — goals/planner/worker/retester roles, the engine, and the guardrails.

## Research & roadmap

- **[research/LANDSCAPE.md](research/LANDSCAPE.md)** — comparable projects (ARTEX
  upstream, XBOW, Strix, PentAGI & research frameworks, Nuclei/ZAP, HackerOne norms,
  guardrail best practice) and where Goliath leads/trails, with cited sources.
- **[research/IMPROVEMENTS.md](research/IMPROVEMENTS.md)** — prioritized,
  decision-ready improvement roadmap (problem / why / change / effort / risk),
  folding in the latent risks found while documenting the code.
- **[research/EVAL-HARNESS-2026-12.md](research/EVAL-HARNESS-2026-12.md)** — end-to-end
  evaluation harness (scaffold) and model-matched baseline methodology (I-19).

## Pre-existing operational docs

`OPS.md`, `lxc-deployment.md`, `local-systemd-deployment.md`, the `traffic-*` docs,
`vulnerability-traffic-evidence.md`, `context-telemetry.md`, `ai-pr-review-technology.md`,
`task-archive-storage.md`, `scanner-user-agent.md`, `chat-bridge.md`, `rsi-lessons.md`.

---
Added by the Documentation & Improvement research pass. Documentation only — no
application code, tests, schema or configs were changed.
