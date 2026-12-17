package apm

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// RecordPanics wraps an HTTP handler so that a panic in it is recorded
// before net/http recovers it. Without it, net/http closes the connection
// and the request's server span ends with no status, as if it had
// succeeded.
//
// Put it inside the handler that starts the server span, so the span is in
// the request's context:
//
//	handler := otelhttp.NewHandler(apm.RecordPanics(mux), "server")
//
// On a panic it marks the active span as an error (status, an exception
// event, and the route the mux matched, if any), sends the panic as an
// ERROR log record with its stack (RecordPanic), then panics again with the
// same value, so net/http, or a recover handler of your own further out,
// still handles it as before. http.ErrAbortHandler is not an error and is
// passed on unrecorded. With capture content off the panic's text leaves
// the span the way any error's does: the span keeps the panic's type.
//
// The handler that ends the span with a deferred End (otelhttp does) makes
// OpenTelemetry Go add an exception event of its own during the panic, so
// such a span carries two; this one comes first and names the type the way
// RecordPanic does.
func RecordPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			if err, ok := v.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
				markPanicSpan(r, v)
				RecordPanic(r.Context(), v)
			}
			panic(v)
		}()
		next.ServeHTTP(w, r)
	})
}

// markPanicSpan sets the request's span to an error for the panic value v.
// The route comes from the pattern a ServeMux matched (Request.Pattern),
// which the span would otherwise lose: the handler that names the span
// after the route does so after the call returns, and a panic skips that.
func markPanicSpan(r *http.Request, v any) {
	sp := trace.SpanFromContext(r.Context())
	if !sp.IsRecording() {
		return
	}
	msg := fmt.Sprint(v)
	if err, ok := v.(error); ok {
		msg = err.Error()
	}
	sp.AddEvent("exception", trace.WithAttributes(
		attribute.String("exception.type", fmt.Sprintf("%T", v)),
		attribute.String("exception.message", msg),
	))
	sp.SetStatus(codes.Error, "panic: "+msg)
	if route := patternRoute(r.Pattern); route != "" {
		sp.SetAttributes(attribute.String("http.route", route))
		sp.SetName(r.Method + " " + route)
	}
}

// patternRoute is the path part of a ServeMux pattern ("GET
// example.com/items/{id}" gives "/items/{id}"), "" for none.
func patternRoute(pattern string) string {
	if i := strings.IndexByte(pattern, '/'); i >= 0 {
		return pattern[i:]
	}
	return ""
}
