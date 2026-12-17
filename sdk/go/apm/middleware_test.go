package apm

import (
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	superbased "github.com/superbasedapp/observer/sdk/go"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// serveWithSpan serves req through h inside a server span of its own
// provider, the way otelhttp.NewHandler would, and returns what the
// handler panicked with (nil for none) and the ended span. It ends the span
// from a closure: otelhttp defers span.End itself, and then the
// OpenTelemetry SDK adds an exception event of its own during a panic; the
// closure keeps that out, so the test sees only what RecordPanics adds.
func serveWithSpan(t *testing.T, h http.Handler, req *http.Request) (any, sdktrace.ReadOnlySpan) {
	t.Helper()
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	t.Cleanup(func() { _ = tp.Shutdown(req.Context()) })
	var got any
	func() {
		defer func() { got = recover() }()
		ctx, sp := tp.Tracer("test").Start(req.Context(), req.Method)
		defer func() { sp.End() }()
		h.ServeHTTP(httptest.NewRecorder(), req.WithContext(ctx))
	}()
	spans := exp.GetSpans().Snapshots()
	if len(spans) != 1 {
		t.Fatalf("%d spans ended, want 1", len(spans))
	}
	return got, spans[0]
}

// AE-9: a handler panic marks the server span as an error, names it after
// the route, sends the panic as a log record in the request's trace, and
// panics again with the same value for net/http to recover.
func TestRecordPanicsMarksTheSpanAndPanicsAgain(t *testing.T) {
	isolate(t)
	g := newGateway(t)
	initOnline(t, g, superbased.Options{Logs: "errors"})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /carts/{id}", func(http.ResponseWriter, *http.Request) { panic("cart is gone") })
	got, span := serveWithSpan(t, RecordPanics(mux), httptest.NewRequest("GET", "/carts/42", nil))
	if got != "cart is gone" {
		t.Fatalf("panicked again with %v, want the handler's value", got)
	}
	if span.Status().Code != codes.Error || span.Status().Description != "panic: cart is gone" {
		t.Errorf("status %v %q", span.Status().Code, span.Status().Description)
	}
	if span.Name() != "GET /carts/{id}" {
		t.Errorf("span name %q", span.Name())
	}
	attrs := map[string]string{}
	for _, kv := range span.Attributes() {
		attrs[string(kv.Key)] = kv.Value.AsString()
	}
	if attrs["http.route"] != "/carts/{id}" {
		t.Errorf("http.route %q", attrs["http.route"])
	}
	if len(span.Events()) != 1 || span.Events()[0].Name != "exception" {
		t.Fatalf("events %v, want one exception", span.Events())
	}
	ev := map[string]string{}
	for _, kv := range span.Events()[0].Attributes {
		ev[string(kv.Key)] = kv.Value.AsString()
	}
	if ev["exception.type"] != "string" || ev["exception.message"] != "cart is gone" {
		t.Errorf("exception event %v", ev)
	}
	flush(t)
	recs := g.logs(t)
	if len(recs) != 1 || recs[0].rec.GetBody().GetStringValue() != "panic: cart is gone" {
		t.Fatalf("records %v", recs)
	}
	if hex.EncodeToString(recs[0].rec.TraceId) != span.SpanContext().TraceID().String() {
		t.Errorf("record trace %x, span trace %s", recs[0].rec.TraceId, span.SpanContext().TraceID())
	}
}

// http.ErrAbortHandler aborts a response on purpose: it passes through
// unrecorded, and a handler that does not panic leaves the span alone.
func TestRecordPanicsLeavesAbortAndSuccess(t *testing.T) {
	isolate(t)
	g := newGateway(t)
	initOnline(t, g, superbased.Options{Logs: "errors"})
	abort := RecordPanics(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	got, span := serveWithSpan(t, abort, httptest.NewRequest("GET", "/stream", nil))
	if err, ok := got.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
		t.Fatalf("panicked again with %v", got)
	}
	if span.Status().Code != codes.Unset || len(span.Events()) != 0 {
		t.Errorf("abort marked the span: %v %v", span.Status(), span.Events())
	}
	ok := RecordPanics(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	got, span = serveWithSpan(t, ok, httptest.NewRequest("GET", "/health", nil))
	if got != nil || span.Status().Code != codes.Unset || span.Name() != "GET" {
		t.Errorf("success: panic %v status %v name %q", got, span.Status(), span.Name())
	}
	flush(t)
	if recs := g.logs(t); len(recs) != 0 {
		t.Errorf("%d records sent, want none", len(recs))
	}
}

func TestPatternRoute(t *testing.T) {
	for pattern, want := range map[string]string{
		"":                             "",
		"/":                            "/",
		"/carts/{id}":                  "/carts/{id}",
		"GET /carts/{id}":              "/carts/{id}",
		"example.com/carts/":           "/carts/",
		"POST example.com/carts/{id}/": "/carts/{id}/",
	} {
		if got := patternRoute(pattern); got != want {
			t.Errorf("patternRoute(%q) = %q, want %q", pattern, got, want)
		}
	}
}
