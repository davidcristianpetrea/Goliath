package metrics

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestRecordLLMUsage(t *testing.T) {
	before := testutil.ToFloat64(llmCallsTotal.WithLabelValues("worker", "ok"))
	RecordLLMUsage("worker", "ok", 100, 50, 10, 5)
	if got := testutil.ToFloat64(llmCallsTotal.WithLabelValues("worker", "ok")); got != before+1 {
		t.Fatalf("llm_calls_total not incremented: got %v want %v", got, before+1)
	}
	if got := testutil.ToFloat64(llmTokensTotal.WithLabelValues("worker", "input")); got < 100 {
		t.Fatalf("input tokens not recorded: got %v", got)
	}
	if got := testutil.ToFloat64(llmTokensTotal.WithLabelValues("worker", "cache_write")); got < 5 {
		t.Fatalf("cache_write tokens not recorded: got %v", got)
	}
}

func TestRecordLLMUsageClampsUnknownLabels(t *testing.T) {
	// An unknown lane or status must fold to a bounded value, never create a new
	// series keyed on arbitrary input.
	RecordLLMUsage("evil.host.example.com", "weird", 1, 1, 0, 0)
	if got := testutil.ToFloat64(llmCallsTotal.WithLabelValues("other", "other")); got < 1 {
		t.Fatalf("unknown worker/status not folded to 'other': got %v", got)
	}
}

func TestTargetGateDecisionBounded(t *testing.T) {
	before := testutil.ToFloat64(targetGateDecisions.WithLabelValues("other"))
	TargetGateDecision("allow")
	TargetGateDecision("deny")
	TargetGateDecision("approval")
	TargetGateDecision("something-else") // must fold to "other"
	if got := testutil.ToFloat64(targetGateDecisions.WithLabelValues("other")); got != before+1 {
		t.Fatalf("unexpected decision not folded to 'other': got %v want %v", got, before+1)
	}
}

func TestInjectionDetectionBounded(t *testing.T) {
	before := testutil.ToFloat64(injectionDetections.WithLabelValues("scope_change"))
	InjectionDetection("scope_change")
	if got := testutil.ToFloat64(injectionDetections.WithLabelValues("scope_change")); got != before+1 {
		t.Fatalf("scope_change not incremented: got %v want %v", got, before+1)
	}
	b2 := testutil.ToFloat64(injectionDetections.WithLabelValues("other"))
	InjectionDetection("evil.host.example.com") // unknown class must fold to "other"
	if got := testutil.ToFloat64(injectionDetections.WithLabelValues("other")); got != b2+1 {
		t.Fatalf("unknown class not folded to 'other': got %v want %v", got, b2+1)
	}
}

func TestAuthzDiffBounded(t *testing.T) {
	before := testutil.ToFloat64(authzDiffTotal.WithLabelValues("other"))
	AuthzDiff("corroborates")
	AuthzDiff("likely_false_positive")
	AuthzDiff("inconclusive")
	AuthzDiff("blocked")
	AuthzDiff("error")
	AuthzDiff("evil.host.example.com") // an unexpected value must fold to "other"
	if got := testutil.ToFloat64(authzDiffTotal.WithLabelValues("other")); got != before+1 {
		t.Fatalf("unexpected authz-diff result not folded to 'other': got %v want %v", got, before+1)
	}
	if got := testutil.ToFloat64(authzDiffTotal.WithLabelValues("corroborates")); got < 1 {
		t.Fatalf("corroborates result not counted: got %v", got)
	}
}

func TestSimpleCounters(t *testing.T) {
	b1 := testutil.ToFloat64(egressRequests)
	EgressRequest()
	if got := testutil.ToFloat64(egressRequests); got != b1+1 {
		t.Fatalf("egress counter: got %v want %v", got, b1+1)
	}
	b2 := testutil.ToFloat64(loopStalls)
	LoopStall()
	if got := testutil.ToFloat64(loopStalls); got != b2+1 {
		t.Fatalf("loop stall counter: got %v want %v", got, b2+1)
	}
}

func TestActiveLLMCallsGaugeBalances(t *testing.T) {
	start := testutil.ToFloat64(activeLLMCalls)
	LLMCallBegin()
	LLMCallBegin()
	if got := testutil.ToFloat64(activeLLMCalls); got != start+2 {
		t.Fatalf("gauge after 2 begins: got %v want %v", got, start+2)
	}
	LLMCallEnd()
	LLMCallEnd()
	if got := testutil.ToFloat64(activeLLMCalls); got != start {
		t.Fatalf("gauge back to baseline: got %v want %v", got, start)
	}
}

func TestFPGuardAndDedup(t *testing.T) {
	bd := testutil.ToFloat64(fpGuardTotal.WithLabelValues("downgrade"))
	FPGuard("downgrade")
	if got := testutil.ToFloat64(fpGuardTotal.WithLabelValues("downgrade")); got != bd+1 {
		t.Fatalf("fp downgrade: got %v want %v", got, bd+1)
	}
	bf := testutil.ToFloat64(dedupSuppressions.WithLabelValues("fingerprint"))
	DedupSuppressed("fingerprint")
	if got := testutil.ToFloat64(dedupSuppressions.WithLabelValues("fingerprint")); got != bf+1 {
		t.Fatalf("dedup fingerprint: got %v want %v", got, bf+1)
	}
}

// TestHandlerExposesMetricsWithoutTargets is the privacy guard: scrape the
// endpoint and assert our metric names are present and that nothing a label could
// leak (a sample target token) appears in the exposition.
func TestHandlerExposesMetricsWithoutTargets(t *testing.T) {
	// Drive some activity whose arguments include a (fake) target identifier; it
	// must never reach the exposition because no helper accepts a host argument.
	RecordLLMUsage("planner", "ok", 7, 3, 0, 0)
	TargetGateDecision("deny")

	srv := httptest.NewServer(Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	text := string(body)

	for _, want := range []string{
		"goliath_active_llm_calls",
		"goliath_llm_calls_total",
		"goliath_llm_tokens_total",
		"goliath_target_gate_decisions_total",
		"goliath_fp_guard_total",
		"goliath_dedup_suppressions_total",
		"goliath_egress_requests_total",
		"goliath_loop_stalls_total",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("exposition missing metric %q", want)
		}
	}
	// No label named host/target/url should exist on any of our series.
	for _, forbidden := range []string{"host=", "target=", "url=", "program="} {
		if strings.Contains(text, forbidden) {
			t.Errorf("exposition contains a forbidden label key %q", forbidden)
		}
	}
}

func TestTracingDisabledByDefault(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	if TracingEnabled() {
		t.Fatal("tracing should be disabled with no OTLP endpoint set")
	}
	shutdown, err := InitTracing(context.Background())
	if err != nil {
		t.Fatalf("InitTracing (disabled) returned error: %v", err)
	}
	// StartSpan must be a safe no-op and the returned span must be non-recording.
	_, span := StartSpan(context.Background(), "agent.plan")
	if span.IsRecording() {
		t.Fatal("span should not record when tracing is disabled")
	}
	span.End()
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown no-op returned error: %v", err)
	}
}

func TestTracingEnabledDetectsEnv(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "localhost:4317")
	if !TracingEnabled() {
		t.Fatal("tracing should be enabled when OTLP endpoint is set")
	}
}
