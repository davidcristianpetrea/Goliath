package metrics

import (
	"context"
	"os"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
)

// tracerName is the instrumentation scope for all Goliath spans.
const tracerName = "github.com/Autumn-27/artex/metrics"

// Tracing is OPTIONAL and OFF by default. Until InitTracing installs an exporter,
// the global OTel TracerProvider is a no-op: StartSpan returns a non-recording
// span and costs almost nothing, so the agent loop is safe to instrument
// unconditionally and nothing breaks in environments without a collector.
//
// Tracing turns on only when an OTLP endpoint is configured via the standard
// OTel environment variables (OTEL_EXPORTER_OTLP_ENDPOINT or
// OTEL_EXPORTER_OTLP_TRACES_ENDPOINT). This mirrors the metrics privacy rule:
// span NAMES are fixed strings and span ATTRIBUTES must be bounded — never a
// hostname, program name, URL, or any PII/credential.

// TracingEnabled reports whether an OTLP endpoint is configured in the
// environment. When false, InitTracing is a no-op and spans do not record.
func TracingEnabled() bool {
	return os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" ||
		os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") != ""
}

// InitTracing installs an OTLP/gRPC trace exporter and a batching
// TracerProvider when (and only when) an OTLP endpoint is configured. It returns
// a shutdown function to flush pending spans on exit; the shutdown is always
// safe to call (a no-op when tracing is disabled).
//
// Endpoint, headers, TLS, and sampling are all read from the standard OTEL_*
// environment variables by the exporter and SDK, so operators configure the
// collector without any Goliath-specific config surface.
func InitTracing(ctx context.Context) (shutdown func(context.Context) error, err error) {
	noop := func(context.Context) error { return nil }
	if !TracingEnabled() {
		return noop, nil
	}

	exp, err := otlptracegrpc.New(ctx)
	if err != nil {
		return noop, err
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(semconv.ServiceName("goliath")),
		resource.WithFromEnv(), // OTEL_RESOURCE_ATTRIBUTES / OTEL_SERVICE_NAME
		resource.WithProcessPID(),
	)
	if err != nil {
		// A partial resource is still usable; keep going with what we have.
		res = resource.Default()
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(res),
	)
	otel.SetTracerProvider(tp)
	return tp.Shutdown, nil
}

// StartSpan starts a span on the global tracer. When tracing is disabled this is
// a cheap no-op that returns the input context and a non-recording span, so call
// sites can wrap the plan/execute/tool phases unconditionally.
//
// Keep span names fixed and low-cardinality (e.g. "agent.plan", "agent.execute",
// "agent.tool"). Do NOT attach target identifiers as attributes.
func StartSpan(ctx context.Context, name string, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	return otel.Tracer(tracerName).Start(ctx, name, trace.WithAttributes(attrs...))
}
