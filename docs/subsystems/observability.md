# Observability: metrics & tracing

Goliath exposes Prometheus-style metrics and optional OpenTelemetry (OTLP)
tracing. Both live in the leaf package [`metrics`](../../metrics) so they can be
imported anywhere without creating an import cycle.

## The cardinality / privacy contract (read this first)

> **Metric labels and trace attributes MUST NOT contain live target identifiers
> (hostnames, program/bug-bounty names, URLs, IPs) or any PII/credentials.**

Two reasons, both hard constraints:

1. **Leakage.** This repository is public and the `/metrics` endpoint can be
   scraped. A target name in a label or a span attribute would publish who is
   being tested.
2. **Cardinality.** Targets, URLs and task ids are unbounded. One Prometheus
   time series is created per distinct label-value combination, so a host label
   would blow up the series count and the scrape.

**Rule in practice:** only use *bounded* labels — values from a small fixed set
known at compile time (a decision kind, a worker lane, a token class). Every
helper in the `metrics` package is designed so a caller *cannot* pass a host or
URL: no exported helper takes a target argument. If you add a metric, keep that
property. A task id as an opaque integer would be bounded enough in principle,
but we keep per-task spend in the DB ledger (`llm_usage`) instead of Prometheus,
because tasks accumulate without bound over a process's life.

## Metrics endpoint

`GET /metrics` — Prometheus text exposition. It is served outside the JWT-gated
`/api` tree (scrapers carry no session token). It is safe to expose by the
contract above: it emits only bounded counters/gauges plus Go runtime and
process stats — never target names, request/response content, or secrets.
Operators who want it private should restrict it at the network layer (bind
address, firewall, or a reverse proxy with auth).

### Exported series (all prefixed `goliath_`)

| Metric | Type | Labels (bounded) | Hook site |
|---|---|---|---|
| `active_llm_calls` | gauge | — | `Engine.BeginLLMCall` / `EndLLMCall` (`server/engine.go`). Aggregate of `Engine.ActiveLLMCalls` across tasks. |
| `llm_calls_total` | counter | `worker`, `status` | `DB.InsertLLMUsage` (`db/llm_usage.go`) — the always-on usage ledger. |
| `llm_tokens_total` | counter | `worker`, `kind` (`input`/`output`/`cache_read`/`cache_write`) | same as above. |
| `target_gate_decisions_total` | counter | `decision` (`allow`/`deny`/`approval`) | guard tool-gate (`guard/guard.go`): `record()` for allow/deny, target-approval request for `approval`. Encompasses the asset target gate. |
| `fp_guard_total` | counter | `action` (`downgrade`/`suppress`) | `agent/tools.go` (suppress on report) and `server/finding_verification.go` (downgrade on verify). |
| `dedup_suppressions_total` | counter | `source` (`fingerprint`/`triage`) | `agent/tools.go` report_finding dedup branches. |
| `egress_requests_total` | counter | — | governed egress transport (`egress/egress.go`). |
| `loop_stalls_total` | counter | — | idle-turn rerun nudge (`server/engine.go`). |

`worker` is clamped to a known lane set (`worker`, `planner`, `mainagent`,
`goals`, `judge`, `compactor`); anything else folds to `other`. Every other
label value is likewise validated and folds to `other` on an unexpected input,
so no unexpected string can grow the series set.

**Why no per-host egress label.** "Per-host egress counts" is intentionally *not*
exported with a host label — the host is a live target identifier. The aggregate
`egress_requests_total` is exported; per-host detail stays in the egress
governor's `Snapshot()` and logs, which are not published.

**Why no live cost series.** Per-call cost depends on profile pricing and is not
present at the metering hook. Token counters are exported (`llm_tokens_total`);
monetary cost is derived from tokens × profile price in the DB aggregates and
the existing usage API endpoints, not emitted as a Prometheus series, to avoid
threading the pricing table through the hot path. (Recommendation: if a live
cost counter is wanted later, compute it where `applyCostEur` already resolves
pricing and add a single unlabeled `goliath_llm_cost_total`.)

## Tracing (optional, off by default)

OpenTelemetry spans wrap the agent loop's three phases:

- `agent.plan` — around `planner.Plan` (`server/engine.go`)
- `agent.execute` — around `worker.Execute` (`server/engine.go`)
- `agent.tool` — around the guard's `preToolUse` (`guard/guard.go`)

Tracing is **off unless an OTLP endpoint is configured** via the standard OTel
environment variables:

- `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`)
- plus the usual `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_RESOURCE_ATTRIBUTES`,
  `OTEL_SERVICE_NAME`, sampling vars, etc. — read directly by the SDK/exporter.

When unset, `InitTracing` installs nothing and the global tracer stays a no-op:
`StartSpan` returns a non-recording span, so the phase wrappers cost almost
nothing and **nothing breaks in environments without a collector.** `InitTracing`
is called once at startup (`cmd/artex/main.go`) and its shutdown flushes pending
spans on exit.

**Span attributes follow the same contract as labels:** span *names* are fixed
strings; do not attach hostnames, URLs, program names, or PII as attributes. The
tool name is deliberately *not* attached to `agent.tool` spans (custom tool names
could carry target identifiers).
