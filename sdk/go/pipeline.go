package superbased

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

const truncatedMark = "…[truncated]"

// pipeline is what happens to a finished span before the SDK exports it: the
// vendor scope filter, the attached-mode sample filter, the ShouldExport hook
// and the content rules (CaptureContent, Mask, MaxContentChars). The original
// span is never changed: a rewritten span is exported as a copy, so a host's
// other processors see the original.
//
// With CaptureContent off an error leaves with its type and no text
// (SDKLOG-5, sdk/contract/span-content-cases.json): no attribute that names
// an error's free text (isErrorTextKey), on the span or an event, so an
// exception event keeps exception.type and exception.escaped and never a
// message or a stack; an Error status description becomes the error's type.
type pipeline struct {
	captureContent    bool
	maxContentChars   int
	mask              func(any, string) (any, error)
	shouldExport      func(sdktrace.ReadOnlySpan) bool
	exportRatio       float64 // < 1 only when the host's sampler decided (attached mode)
	ratioSet          bool
	dropScopePrefixes []string
}

// counters are the pipeline's diagnostics counters.
type counters struct {
	mu                     sync.Mutex
	sampledOutSpans        int64
	filteredSpans          int64
	maskErrors             int64
	shouldExportErrors     int64
	vendorSpansDropped     int64
	usageNetInputCorrected int64
	lastHookError          string
}

var pipeCounters = &counters{}

func (c *counters) add(field *int64, err string) {
	c.mu.Lock()
	*field++
	if err != "" {
		if len(err) > 500 {
			err = err[:500]
		}
		c.lastHookError = err
	}
	c.mu.Unlock()
}

func (c *counters) reset() {
	c.mu.Lock()
	c.sampledOutSpans, c.filteredSpans, c.maskErrors, c.shouldExportErrors = 0, 0, 0, 0
	c.vendorSpansDropped, c.usageNetInputCorrected, c.lastHookError = 0, 0, ""
	c.mu.Unlock()
}

// keepByRatio is the OpenTelemetry TraceIDRatioBased decision for a trace id,
// so every service sampling at the same rate agrees.
func keepByRatio(id [16]byte, rate float64) bool {
	r := sdktrace.TraceIDRatioBased(rate).ShouldSample(sdktrace.SamplingParameters{TraceID: id})
	return r.Decision == sdktrace.RecordAndSample
}

func truncateText(s string, limit int) string {
	if limit > 0 && utf8.RuneCountInString(s) > limit {
		return string([]rune(s)[:limit]) + truncatedMark
	}
	return s
}

// fromAny turns a hook's return into an attribute value: a string, bool,
// number or slice of those as is, anything else stringified.
func fromAny(key string, v any) attribute.KeyValue {
	switch t := v.(type) {
	case string:
		return attribute.String(key, t)
	case bool:
		return attribute.Bool(key, t)
	case int:
		return attribute.Int(key, t)
	case int64:
		return attribute.Int64(key, t)
	case float64:
		return attribute.Float64(key, t)
	case []string:
		return attribute.StringSlice(key, t)
	case []bool:
		return attribute.BoolSlice(key, t)
	case []int64:
		return attribute.Int64Slice(key, t)
	case []float64:
		return attribute.Float64Slice(key, t)
	case attribute.Value:
		return attribute.KeyValue{Key: attribute.Key(key), Value: t}
	}
	return attribute.String(key, fmt.Sprint(v))
}

// contentValue is (keep, new value) for one content attribute.
func (p *pipeline) contentValue(kv attribute.KeyValue) (bool, attribute.KeyValue) {
	if !p.captureContent {
		return false, kv
	}
	key := string(kv.Key)
	if p.mask != nil {
		out, err := callMask(p.mask, kv.Value.AsInterface(), key)
		if err != nil {
			pipeCounters.add(&pipeCounters.maskErrors, fmt.Sprintf("mask(%s): %v", key, err))
			return false, kv
		}
		if out == nil {
			return false, kv
		}
		kv = fromAny(key, out)
	}
	if kv.Value.Type() == attribute.STRING && p.maxContentChars > 0 {
		kv = attribute.String(key, truncateText(kv.Value.AsString(), p.maxContentChars))
	}
	return true, kv
}

func callMask(fn func(any, string) (any, error), v any, key string) (out any, err error) {
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, fmt.Errorf("panic: %v", r)
		}
	}()
	return fn(v, key)
}

// freeTextWords are the words that name free text: the gateway classifier's
// own (internal/orgserver/gateway/classify freeTextWords; suffix: also the
// end of the last word, so errorMessage matches), pinned by
// sdk/contract/span-content-cases.json.
var freeTextWords = []struct {
	word   string
	suffix bool
}{
	{"message", true},
	{"messages", true},
	{"description", true},
	{"reason", true},
	{"detail", true},
	{"details", true},
	{"summary", true},
	{"explanation", true},
	{"comment", true},
	{"comments", true},
	{"stacktrace", true},
	{"traceback", true},
	{"text", false},
	{"body", false},
	{"msg", false},
	{"desc", false},
	{"note", false},
	{"notes", false},
	{"content", false},
}

var (
	// stackWords are last words that name a stack (error.stack, error.stack_trace).
	stackWords = []string{"stack", "trace"}
	// errorWordPrefixes and errorWords: a word that starts with one, or is one, names an error.
	errorWordPrefixes = []string{"error", "exception", "status"}
	errorWords        = []string{"err"}
)

const (
	keyExceptionEventType = "exception.type"
	keyErrorTypeAttr      = "error.type"
)

// isErrorTextKey reports whether key names an error's free text (a message,
// a stack, a status description): its last word names free text and one of
// its words names an error. With CaptureContent off such an attribute never
// leaves.
func isErrorTextKey(key string) bool {
	words := strings.FieldsFunc(strings.ToLower(key), func(r rune) bool { return strings.ContainsRune("._-/:", r) })
	if len(words) == 0 {
		return false
	}
	last := words[len(words)-1]
	free := false
	for _, w := range stackWords {
		free = free || last == w
	}
	for _, w := range freeTextWords {
		free = free || last == w.word || (w.suffix && strings.HasSuffix(last, w.word))
	}
	if !free {
		return false
	}
	for _, w := range words {
		for _, e := range errorWords {
			if w == e {
				return true
			}
		}
		for _, pre := range errorWordPrefixes {
			if strings.HasPrefix(w, pre) {
				return true
			}
		}
	}
	return false
}

// errorTypeName is an error's type as the OpenTelemetry SDK names it in
// exception.type (RecordError).
func errorTypeName(err error) string {
	t := reflect.TypeOf(err)
	if t == nil {
		return ""
	}
	if t.PkgPath() == "" && t.Name() == "" {
		return t.String()
	}
	return t.PkgPath() + "." + t.Name()
}

// spanErrorType is the type of the span's first exception event that names
// one, else its error.type; "" when neither.
func spanErrorType(s sdktrace.ReadOnlySpan) string {
	for _, ev := range s.Events() {
		if ev.Name != "exception" {
			continue
		}
		for _, kv := range ev.Attributes {
			if string(kv.Key) == keyExceptionEventType && kv.Value.Type() == attribute.STRING {
				if t := strings.TrimSpace(kv.Value.AsString()); t != "" {
					return t
				}
			}
		}
	}
	for _, kv := range s.Attributes() {
		if string(kv.Key) == keyErrorTypeAttr && kv.Value.Type() == attribute.STRING {
			return strings.TrimSpace(kv.Value.AsString())
		}
	}
	return ""
}

// statusWithoutText is the status to export with content off, nil when it
// carries no text: an Error's description becomes the error's type (none
// when there is no type), any other description goes. A description the app
// set itself is free text too.
func statusWithoutText(s sdktrace.ReadOnlySpan) *sdktrace.Status {
	st := s.Status()
	if st.Description == "" {
		return nil
	}
	if st.Code != codes.Error {
		return &sdktrace.Status{Code: st.Code}
	}
	t := spanErrorType(s)
	if t == st.Description {
		return nil
	}
	return &sdktrace.Status{Code: codes.Error, Description: t}
}

// rewrite returns new attributes when a content rule changes attrs (nil: no
// change). With content off an error's free text goes too.
func (p *pipeline) rewrite(attrs []attribute.KeyValue) []attribute.KeyValue {
	out := make([]attribute.KeyValue, 0, len(attrs))
	changed := false
	for _, kv := range attrs {
		if !p.captureContent && isErrorTextKey(string(kv.Key)) {
			changed = true
			continue
		}
		if !IsContentKey(string(kv.Key)) {
			out = append(out, kv)
			continue
		}
		keep, nkv := p.contentValue(kv)
		if !keep {
			changed = true
			continue
		}
		if nkv.Value != kv.Value {
			changed = true
		}
		out = append(out, nkv)
	}
	if !changed {
		return nil
	}
	return out
}

func (p *pipeline) needsContentRules() bool {
	return !p.captureContent || p.mask != nil || p.maxContentChars > 0
}

func (p *pipeline) applyContentRules(s sdktrace.ReadOnlySpan) (out sdktrace.ReadOnlySpan) {
	if !p.needsContentRules() {
		return s
	}
	defer func() {
		// A span the rules cannot process is exported without its content,
		// never with it.
		if r := recover(); r != nil {
			pipeCounters.add(&pipeCounters.maskErrors, fmt.Sprintf("content rules: panic: %v", r))
			out = p.stripAll(s)
		}
	}()
	newAttrs := p.rewrite(s.Attributes())
	events := s.Events()
	var newEvents []sdktrace.Event
	for i, ev := range events {
		if ea := p.rewrite(ev.Attributes); ea != nil {
			if newEvents == nil {
				newEvents = append([]sdktrace.Event(nil), events...)
			}
			newEvents[i].Attributes = ea
		}
	}
	var status *sdktrace.Status
	if !p.captureContent {
		status = statusWithoutText(s)
	}
	if newAttrs == nil && newEvents == nil && status == nil {
		return s
	}
	stub := tracetest.SpanStubFromReadOnlySpan(s)
	if newAttrs != nil {
		stub.Attributes = newAttrs
	}
	if newEvents != nil {
		stub.Events = newEvents
	}
	if status != nil {
		stub.Status = *status
	}
	return stub.Snapshot()
}

// stripAll is the span with no content attributes and no events; with
// content off, no error free text and no status text either. nil (the span
// is dropped) when even that cannot be built.
func (p *pipeline) stripAll(s sdktrace.ReadOnlySpan) (out sdktrace.ReadOnlySpan) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	stub := tracetest.SpanStubFromReadOnlySpan(s)
	attrs := make([]attribute.KeyValue, 0, len(stub.Attributes))
	for _, kv := range stub.Attributes {
		if !IsContentKey(string(kv.Key)) && (p.captureContent || !isErrorTextKey(string(kv.Key))) {
			attrs = append(attrs, kv)
		}
	}
	stub.Attributes = attrs
	stub.Events = nil
	if !p.captureContent {
		stub.Status = sdktrace.Status{Code: stub.Status.Code}
	}
	return stub.Snapshot()
}

func callShouldExport(fn func(sdktrace.ReadOnlySpan) bool, s sdktrace.ReadOnlySpan) (ok bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			ok, err = true, fmt.Errorf("panic: %v", r)
		}
	}()
	return fn(s), nil
}

// decide is the span to hand to the exporter, or nil to drop it (counted).
func (p *pipeline) decide(s sdktrace.ReadOnlySpan) sdktrace.ReadOnlySpan {
	if len(p.dropScopePrefixes) > 0 {
		scope := s.InstrumentationScope().Name
		for _, pre := range p.dropScopePrefixes {
			if scope != "" && strings.HasPrefix(scope, pre) {
				pipeCounters.add(&pipeCounters.vendorSpansDropped, "")
				return nil
			}
		}
	}
	if p.ratioSet && p.exportRatio < 1 && !keepByRatio(s.SpanContext().TraceID(), p.exportRatio) {
		pipeCounters.add(&pipeCounters.sampledOutSpans, "")
		return nil
	}
	if p.shouldExport != nil {
		ok, err := callShouldExport(p.shouldExport, s)
		if err != nil {
			pipeCounters.add(&pipeCounters.shouldExportErrors, "ShouldExport: "+err.Error())
		}
		if !ok {
			pipeCounters.add(&pipeCounters.filteredSpans, "")
			return nil
		}
	}
	return p.applyContentRules(s)
}

// switchableSampler is the sampler of a provider the SDK owns: parent-based
// (or not) trace-id ratio, swappable by a later Init.
type switchableSampler struct {
	inner atomic.Pointer[sdktrace.Sampler]
}

func newSwitchableSampler() *switchableSampler {
	s := &switchableSampler{}
	s.set(1, true)
	return s
}

func (s *switchableSampler) set(rate float64, parentBased bool) {
	var root sdktrace.Sampler
	switch {
	case rate >= 1:
		root = sdktrace.AlwaysSample()
	case rate <= 0:
		root = sdktrace.NeverSample()
	default:
		root = sdktrace.TraceIDRatioBased(rate)
	}
	if parentBased {
		root = sdktrace.ParentBased(root)
	}
	s.inner.Store(&root)
}

func (s *switchableSampler) ShouldSample(p sdktrace.SamplingParameters) sdktrace.SamplingResult {
	return (*s.inner.Load()).ShouldSample(p)
}

func (s *switchableSampler) Description() string {
	return "SuperbasedSampler{" + (*s.inner.Load()).Description() + "}"
}
