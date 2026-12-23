// Package metrics is Goliath's observability leaf: Prometheus-style metrics
// exposed at /metrics, plus optional OpenTelemetry tracing (see tracing.go).
//
// It is deliberately a LEAF package — it imports only the Prometheus/OTel client
// libraries and the standard library, never any Goliath package. Every other
// subsystem (server, guard, db, agent, egress) imports metrics, so there is no
// import cycle and the hooks stay one-directional.
//
// CARDINALITY / PRIVACY CONTRACT (non-negotiable — read before adding a metric):
//
//	Metric labels MUST NOT contain live target identifiers (hostnames, program
//	names, URLs, IPs) or any PII/credentials. This repository is PUBLIC and a
//	/metrics endpoint can be scraped, so a target name in a label would both leak
//	data and explode time-series cardinality. Use only BOUNDED labels — values
//	drawn from a small fixed set known at compile time (e.g. a decision kind, a
//	worker lane, a token class). A task id as an opaque integer would be bounded
//	enough in principle, but we avoid per-task series entirely here: tasks are
//	unbounded over the life of a process, so task-scoped counts stay in the DB
//	ledger, not in Prometheus.
//
// Every exported helper in this package is safe for concurrent use and cheap
// enough to call on the hot path. Helpers never take a host/target/URL argument,
// by construction, so a caller cannot accidentally leak one into a label.
package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const namespace = "goliath"

// reg is a dedicated registry so Goliath's metrics never collide with, or depend
// on, the process-global default registry.
var reg = prometheus.NewRegistry()

var (
	activeLLMCalls = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "active_llm_calls",
		Help:      "In-flight LLM provider calls across all tasks (sum, not per-task).",
	})

	llmCallsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "llm_calls_total",
		Help:      "LLM provider calls metered, by lane and outcome.",
	}, []string{"worker", "status"})

	// kind is one of: input, output, cache_read, cache_write (bounded).
	llmTokensTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "llm_tokens_total",
		Help:      "LLM tokens metered, by lane and token class. No per-task labels (see cardinality contract).",
	}, []string{"worker", "kind"})

	// decision is one of: allow, deny, approval (bounded). This counts the guard
	// tool-gate decisions, which encompass the asset target gate.
	targetGateDecisions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "target_gate_decisions_total",
		Help:      "Guard tool-gate decisions (includes the asset target gate), by decision. No tool/target names.",
	}, []string{"decision"})

	// action is one of: downgrade, suppress (bounded).
	fpGuardTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "fp_guard_total",
		Help:      "False-positive guard actions applied to findings, by action.",
	}, []string{"action"})

	// source is one of: fingerprint, triage (bounded).
	dedupSuppressions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "dedup_suppressions_total",
		Help:      "Finding registrations suppressed as duplicates, by dedup source.",
	}, []string{"source"})

	// Egress is counted in aggregate only. A per-host breakdown is deliberately
	// NOT exported: the host is a live target identifier. Per-host detail stays in
	// the egress governor's Snapshot()/logs.
	egressRequests = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "egress_requests_total",
		Help:      "Governed outbound HTTP requests. No host label by design (privacy/cardinality).",
	})

	loopStalls = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "loop_stalls_total",
		Help:      "Idle-turn loop stalls (model emitted thinking only) that triggered a rerun nudge.",
	})

	// class is one of the injection.Class values: scope_change, nonce_spoof,
	// forbidden_tool, else "other" (bounded). Counts deterministic runtime
	// prompt-injection detections over untrusted spans (I-16). No target names.
	injectionDetections = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "injection_detections_total",
		Help:      "Runtime prompt-injection signatures detected in untrusted spans, by signature class.",
	}, []string{"class"})

	// result is one of: corroborates, likely_false_positive, inconclusive,
	// blocked, error (bounded). Counts authorization-diff verifications (I-18) by
	// outcome. No finding ids, identity labels, hosts or credentials.
	authzDiffTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "authz_diff_total",
		Help:      "Authorization-diff (IDOR/BAC) verifications, by result. No target/identity/credential labels.",
	}, []string{"result"})
)

func init() {
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		activeLLMCalls,
		llmCallsTotal,
		llmTokensTotal,
		targetGateDecisions,
		fpGuardTotal,
		dedupSuppressions,
		egressRequests,
		loopStalls,
		injectionDetections,
		authzDiffTotal,
	)
}

// knownInjectionClasses bounds the injection-detection class label to the fixed
// signature-class set, so an unexpected value can never grow the series.
var knownInjectionClasses = map[string]struct{}{
	"scope_change":   {},
	"nonce_spoof":    {},
	"forbidden_tool": {},
}

// Handler returns the HTTP handler that serves the Prometheus exposition at
// /metrics. It exposes only the counters/gauges declared above plus Go runtime
// and process metrics — never target names, request bodies, or secrets.
func Handler() http.Handler {
	return promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
}

// Registry exposes the dedicated registry (for tests and advanced wiring).
func Registry() *prometheus.Registry { return reg }

// knownWorkers bounds the worker label so an unexpected lane name can never grow
// the time-series set. Values mirror db.LLMUsage.Worker lanes.
var knownWorkers = map[string]struct{}{
	"worker":    {},
	"planner":   {},
	"mainagent": {},
	"goals":     {},
	"judge":     {},
	"compactor": {},
}

func workerLabel(w string) string {
	if _, ok := knownWorkers[w]; ok {
		return w
	}
	return "other"
}

// LLMCallBegin / LLMCallEnd move the in-flight gauge. They are wired to the
// engine's BeginLLMCall/EndLLMCall so the gauge mirrors Engine.ActiveLLMCalls in
// aggregate.
func LLMCallBegin() { activeLLMCalls.Inc() }
func LLMCallEnd()   { activeLLMCalls.Dec() }

// RecordLLMUsage records one metered provider call: its outcome and token
// counts. worker is clamped to a bounded lane set; status should be "ok" or
// "error". Token arguments are per-call deltas.
func RecordLLMUsage(worker, status string, input, output, cacheRead, cacheWrite int) {
	w := workerLabel(worker)
	if status != "ok" && status != "error" {
		status = "other"
	}
	llmCallsTotal.WithLabelValues(w, status).Inc()
	if input > 0 {
		llmTokensTotal.WithLabelValues(w, "input").Add(float64(input))
	}
	if output > 0 {
		llmTokensTotal.WithLabelValues(w, "output").Add(float64(output))
	}
	if cacheRead > 0 {
		llmTokensTotal.WithLabelValues(w, "cache_read").Add(float64(cacheRead))
	}
	if cacheWrite > 0 {
		llmTokensTotal.WithLabelValues(w, "cache_write").Add(float64(cacheWrite))
	}
}

// TargetGateDecision counts one guard tool-gate decision. decision must be one
// of "allow", "deny", "approval"; any other value is folded to "other".
func TargetGateDecision(decision string) {
	switch decision {
	case "allow", "deny", "approval":
	default:
		decision = "other"
	}
	targetGateDecisions.WithLabelValues(decision).Inc()
}

// FPGuard counts one false-positive guard action. action must be "downgrade" or
// "suppress".
func FPGuard(action string) {
	if action != "downgrade" && action != "suppress" {
		action = "other"
	}
	fpGuardTotal.WithLabelValues(action).Inc()
}

// DedupSuppressed counts one finding suppressed as a duplicate. source must be
// "fingerprint" or "triage".
func DedupSuppressed(source string) {
	if source != "fingerprint" && source != "triage" {
		source = "other"
	}
	dedupSuppressions.WithLabelValues(source).Inc()
}

// EgressRequest counts one governed outbound HTTP request. It takes no host
// argument by design.
func EgressRequest() { egressRequests.Inc() }

// LoopStall counts one idle-turn stall that triggered a rerun nudge.
func LoopStall() { loopStalls.Inc() }

// InjectionDetection counts one runtime prompt-injection detection over an
// untrusted span. class should be an injection.Class value; any unknown value is
// folded to "other" so the label set stays bounded.
func InjectionDetection(class string) {
	if _, ok := knownInjectionClasses[class]; !ok {
		class = "other"
	}
	injectionDetections.WithLabelValues(class).Inc()
}

// AuthzDiff counts one authorization-diff verification (I-18) by its result.
// result must be one of "corroborates", "likely_false_positive",
// "inconclusive", "blocked" or "error"; any other value folds to "other". It
// takes no finding id, identity label, host or credential by design.
func AuthzDiff(result string) {
	switch result {
	case "corroborates", "likely_false_positive", "inconclusive", "blocked", "error":
	default:
		result = "other"
	}
	authzDiffTotal.WithLabelValues(result).Inc()
}
