package apm

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"

	"github.com/superbasedapp/observer/sdk/go/internal/collect"
	"go.opentelemetry.io/otel/trace"
)

// HandlerOption configures Handler.
type HandlerOption func(*handler)

// WithName sets the scope name of the records the handler sends (default
// the service name).
func WithName(name string) HandlerOption {
	return func(h *handler) { h.name = name }
}

// Handler wraps next: every record still goes to next as before, and the
// records the SDK's log mode selects also go to the organization's gateway
// as OTLP log records. next may be nil (only the SDK sees the records).
//
// The record's message is the body; an attribute whose value is an error
// gives the record exception.type (the error's dynamic type) and
// exception.message; the code location of the log call is sent as
// code.function.name, code.file.path and code.line.number. Other
// attributes go only with LogAttributes on, at most 32 of them, a group's
// keys joined with dots. A record logged inside a span carries the span's
// trace and span ids.
//
// Before superbased.Init starts the log collector, and after Shutdown, the
// handler only passes records to next.
//
// next must not be slog's own default handler (slog.Default().Handler()
// before any slog.SetDefault): it writes through the log package, which
// slog.SetDefault points back at the new handler, so the first record would
// deadlock (Go's behaviour, with or without the SDK). Handler swaps that one
// handler for a text handler on stderr and says so in one line.
func Handler(next slog.Handler, opts ...HandlerOption) slog.Handler {
	if next != nil && fmt.Sprintf("%T", next) == slogDefaultHandler {
		next = slog.NewTextHandler(handlerStderr, nil)
		slog.New(next).Warn("superbased: apm.Handler was given slog's default handler, which hangs once installed with slog.SetDefault; " +
			"your records go to a text handler on stderr instead (pass your own handler, for example slog.NewTextHandler(os.Stderr, nil))")
	}
	h := &handler{next: next}
	for _, o := range opts {
		if o != nil {
			o(h)
		}
	}
	return h
}

// slogDefaultHandler is the type of slog's default handler (unexported in
// log/slog, so named by its printed type).
const slogDefaultHandler = "*slog.defaultHandler"

// handlerStderr is where the stand-in for slog's default handler writes
// (a variable for tests).
var handlerStderr io.Writer = os.Stderr

// handler is the slog handler. attrs are the attributes WithAttrs added,
// each under its group prefix; group is the prefix of the record's own.
type handler struct {
	next  slog.Handler
	name  string
	attrs []groupedAttr
	group string
}

type groupedAttr struct {
	prefix string
	attr   slog.Attr
}

// severity maps a slog level: level + 9, clamped to 1..24 (DEBUG 5, INFO 9,
// WARN 13, ERROR 17).
func severity(l slog.Level) int {
	return min(max(int(l)+9, 1), 24)
}

// spanOf is the span state of ctx.
func spanOf(ctx context.Context) collect.Span {
	sc := trace.SpanContextFromContext(ctx)
	switch {
	case !sc.IsValid():
		return collect.SpanNone
	case sc.IsSampled():
		return collect.SpanSampled
	}
	return collect.SpanUnsampled
}

// Enabled: next would take the record, or the log mode selects it.
func (h *handler) Enabled(ctx context.Context, l slog.Level) bool {
	if h.next != nil && h.next.Enabled(ctx, l) {
		return true
	}
	p := current.Load()
	return p != nil && p.engine.Wants(severity(l), spanOf(ctx))
}

// Handle sends the record to the SDK when the log mode selects it, then to
// next when next takes it.
func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	if p := current.Load(); p != nil {
		h.offer(ctx, p, r)
	}
	if h.next != nil && h.next.Enabled(ctx, r.Level) {
		return h.next.Handle(ctx, r)
	}
	return nil
}

// offer builds the SDK's record. It never panics into the app's call.
func (h *handler) offer(ctx context.Context, p *logsPipe, r slog.Record) {
	defer func() { _ = recover() }()
	sev, span := severity(r.Level), spanOf(ctx)
	if !p.engine.Wants(sev, span) && !isSelf(r.Message) {
		return
	}
	rec := collect.Record{
		Scope: h.scope(p), Severity: sev, SeverityText: r.Level.String(),
		Template: r.Message, Body: r.Message, HasBody: true, Time: r.Time, Span: span,
		Code: codeAt(r.PC),
	}
	add := func(prefix string, a slog.Attr) {
		flatten(prefix, a, &rec)
	}
	for _, ga := range h.attrs {
		add(ga.prefix, ga.attr)
	}
	r.Attrs(func(a slog.Attr) bool {
		add(h.group, a)
		return true
	})
	p.offer(ctx, rec)
}

func isSelf(msg string) bool {
	for _, p := range collect.GoSelfMessagePrefixes {
		if strings.HasPrefix(msg, p) {
			return true
		}
	}
	return false
}

func (h *handler) scope(p *logsPipe) string {
	if h.name != "" {
		return h.name
	}
	return p.cfg.ServiceName
}

// flatten adds one attribute to rec: the first error becomes the
// exception, every attribute an extra (a group's keys joined with dots).
func flatten(prefix string, a slog.Attr, rec *collect.Record) {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		p := prefix
		if a.Key != "" {
			p = prefix + a.Key + "."
		}
		for _, ga := range v.Group() {
			flatten(p, ga, rec)
		}
		return
	}
	if a.Key == "" {
		return
	}
	key := prefix + a.Key
	if v.Kind() == slog.KindAny {
		if err, ok := v.Any().(error); ok && err != nil {
			if rec.Exception == nil {
				rec.Exception = &collect.Exception{Type: fmt.Sprintf("%T", err), Message: err.Error()}
			}
			rec.Extras = append(rec.Extras, collect.Extra{Key: key, Value: err.Error()})
			return
		}
	}
	rec.Extras = append(rec.Extras, collect.Extra{Key: key, Value: extraValue(v)})
}

// extraValue is a slog value as a plain Go value.
func extraValue(v slog.Value) any {
	switch v.Kind() {
	case slog.KindString:
		return v.String()
	case slog.KindInt64:
		return v.Int64()
	case slog.KindUint64:
		return v.Uint64()
	case slog.KindFloat64:
		return v.Float64()
	case slog.KindBool:
		return v.Bool()
	case slog.KindDuration, slog.KindTime:
		return v.String()
	}
	if s, ok := v.Any().(fmt.Stringer); ok {
		return s.String()
	}
	return v.Any()
}

// codeAt is the code location of pc, nil when unknown.
func codeAt(pc uintptr) *collect.Code {
	if pc == 0 {
		return nil
	}
	f, _ := runtime.CallersFrames([]uintptr{pc}).Next()
	if f.Function == "" && f.File == "" {
		return nil
	}
	return &collect.Code{Function: f.Function, File: f.File, Line: f.Line}
}

// WithAttrs returns a handler that adds attrs to every record.
func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	c := *h
	c.attrs = make([]groupedAttr, 0, len(h.attrs)+len(attrs))
	c.attrs = append(c.attrs, h.attrs...)
	for _, a := range attrs {
		c.attrs = append(c.attrs, groupedAttr{prefix: h.group, attr: a})
	}
	if h.next != nil {
		c.next = h.next.WithAttrs(attrs)
	}
	return &c
}

// WithGroup returns a handler that puts the record's own attributes under
// name.
func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := *h
	c.group = h.group + name + "."
	if h.next != nil {
		c.next = h.next.WithGroup(name)
	}
	return &c
}
