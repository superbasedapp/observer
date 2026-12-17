package superbased

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// spancontent_test.go runs sdk/contract/span-content-cases.json: what leaves
// on an error span with CaptureContent off (SDKLOG-5). Python, TypeScript and
// Java run the same file; tests/sdkcontract pins it to the server.

const spanLang = "go"

type spanCase struct {
	Name           string         `json:"name"`
	CaptureContent bool           `json:"capture_content"`
	Mask           bool           `json:"mask"`
	Source         string         `json:"source"`
	Message        string         `json:"message"`
	Cause          string         `json:"cause"`
	StatusText     string         `json:"status_text"`
	ErrorType      string         `json:"error_type"`
	Attributes     map[string]any `json:"attributes"`
	Event          *struct {
		Name       string         `json:"name"`
		Attributes map[string]any `json:"attributes"`
	} `json:"event"`
	Want struct {
		AbsentText     string   `json:"absent_text"`
		Status         string   `json:"status"`
		ExceptionEvent bool     `json:"exception_event"`
		Untouched      bool     `json:"untouched"`
		Dropped        []string `json:"dropped"`
		Kept           []string `json:"kept"`
		EventDropped   []string `json:"event_dropped"`
		EventKept      []string `json:"event_kept"`
	} `json:"want"`
}

type spanSampleJSON struct {
	Attributes map[string]any `json:"attributes"`
	Events     []struct {
		Name       string         `json:"name"`
		Attributes map[string]any `json:"attributes"`
	} `json:"events"`
	Status struct {
		Code        string `json:"code"`
		Description string `json:"description"`
	} `json:"status"`
}

type spanContentFile struct {
	Sentinel      string `json:"sentinel"`
	ErrorTextKeys struct {
		FreeTextWords []struct {
			Word   string `json:"word"`
			Suffix bool   `json:"suffix"`
		} `json:"free_text_words"`
		StackWords        []string `json:"stack_words"`
		ErrorWordPrefixes []string `json:"error_word_prefixes"`
		ErrorWords        []string `json:"error_words"`
		Cases             []struct {
			Key  string `json:"key"`
			Drop bool   `json:"drop"`
		} `json:"cases"`
	} `json:"error_text_keys"`
	FrameLines map[string]string `json:"frame_lines"`
	Cases      struct {
		List []spanCase `json:"list"`
	} `json:"cases"`
	Samples map[string]json.RawMessage `json:"samples"`
}

type spanSamplePair struct {
	On  spanSampleJSON `json:"on"`
	Off spanSampleJSON `json:"off"`
}

func (f spanContentFile) sample(t *testing.T) spanSamplePair {
	t.Helper()
	var p spanSamplePair
	if err := json.Unmarshal(f.Samples[spanLang], &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func loadSpanContent(t *testing.T) spanContentFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(contractDir(), "span-content-cases.json"))
	if err != nil {
		t.Skipf("sdk/contract is not present: %v", err)
	}
	var f spanContentFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSpanContentWordListsAreTheContracts(t *testing.T) {
	f := loadSpanContent(t)
	if len(f.ErrorTextKeys.FreeTextWords) != len(freeTextWords) {
		t.Fatalf("free text words: %d in the contract, %d here", len(f.ErrorTextKeys.FreeTextWords), len(freeTextWords))
	}
	for i, w := range f.ErrorTextKeys.FreeTextWords {
		if freeTextWords[i].word != w.Word || freeTextWords[i].suffix != w.Suffix {
			t.Errorf("word %d: %+v, contract %+v", i, freeTextWords[i], w)
		}
	}
	if !reflect.DeepEqual(stackWords, f.ErrorTextKeys.StackWords) || !reflect.DeepEqual(errorWordPrefixes, f.ErrorTextKeys.ErrorWordPrefixes) || !reflect.DeepEqual(errorWords, f.ErrorTextKeys.ErrorWords) {
		t.Errorf("stack %v prefixes %v words %v", stackWords, errorWordPrefixes, errorWords)
	}
}

func TestSpanContentErrorTextKeys(t *testing.T) {
	for _, c := range loadSpanContent(t).ErrorTextKeys.Cases {
		if got := isErrorTextKey(c.Key); got != c.Drop {
			t.Errorf("%s: %v, want %v", c.Key, got, c.Drop)
		}
	}
}

func toKV(m map[string]any) []attribute.KeyValue {
	var out []attribute.KeyValue
	for k, v := range m {
		switch x := v.(type) {
		case float64:
			out = append(out, attribute.Int64(k, int64(x)))
		default:
			out = append(out, attribute.String(k, fmt.Sprint(x)))
		}
	}
	return out
}

func caseError(c spanCase, frameLine string) error {
	msg := strings.ReplaceAll(c.Message, "{frame_line}", frameLine)
	if c.Cause != "" {
		return fmt.Errorf("%s: %w", msg, errors.New(c.Cause))
	}
	return errors.New(msg)
}

func caseStatusText(c spanCase, err error) string {
	s := c.StatusText
	if err != nil {
		s = strings.ReplaceAll(strings.ReplaceAll(s, "{type}", fmt.Sprintf("%T", err)), "{message}", err.Error())
	}
	return s
}

func runSpanCase(t *testing.T, f spanContentFile, c spanCase) (tracetest.SpanStub, error) {
	t.Helper()
	setup(t)
	// The app's own provider, which the SDK attaches to: an instrumentation's
	// spans reach the SDK's pipeline from it.
	host := sdktrace.NewTracerProvider()
	otel.SetTracerProvider(host)
	o := Options{CaptureContent: Bool(c.CaptureContent)}
	if c.Mask {
		o.Mask = func(any, string) (any, error) { return "MASKED", nil }
	}
	mem := memInit(t, o)
	var err error
	if c.Source != "app_status" {
		err = caseError(c, f.FrameLines[spanLang])
	}
	decorate := func(sp trace.Span) {
		if c.ErrorType != "" {
			sp.SetAttributes(attribute.String("error.type", c.ErrorType))
		}
		sp.SetAttributes(toKV(c.Attributes)...)
		if c.Event != nil {
			sp.AddEvent(c.Event.Name, trace.WithAttributes(toKV(c.Event.Attributes)...))
		}
	}
	ctx := context.Background()
	switch c.Source {
	case "sdk":
		got := WithSpan(ctx, "case", SpanOptions{}, func(_ context.Context, sp trace.Span) error {
			decorate(sp)
			return err
		})
		if got == nil {
			t.Fatal("WithSpan did not return the error")
		}
	case "instrumentation":
		_, sp := host.Tracer("contract.instrumentation").Start(ctx, "case")
		decorate(sp)
		sp.RecordError(err)
		sp.SetStatus(codes.Error, caseStatusText(c, err))
		sp.End()
	default:
		_ = WithSpan(ctx, "case", SpanOptions{}, func(_ context.Context, sp trace.Span) error {
			decorate(sp)
			sp.SetStatus(codes.Error, caseStatusText(c, nil))
			return nil
		})
	}
	Flush(ctx)
	var got []tracetest.SpanStub
	for _, s := range mem.GetSpans() {
		if s.Name == "case" {
			got = append(got, s)
		}
	}
	if len(got) != 1 {
		t.Fatalf("%d spans named case", len(got))
	}
	return got[0], err
}

func spanTexts(s tracetest.SpanStub) []string {
	out := []string{s.Name, s.Status.Description}
	for _, kv := range s.Attributes {
		out = append(out, string(kv.Key), kv.Value.String())
	}
	for _, ev := range s.Events {
		out = append(out, ev.Name)
		for _, kv := range ev.Attributes {
			out = append(out, string(kv.Key), kv.Value.String())
		}
	}
	return out
}

func kvGet(kvs []attribute.KeyValue, key string) (attribute.Value, bool) {
	for _, kv := range kvs {
		if string(kv.Key) == key {
			return kv.Value, true
		}
	}
	return attribute.Value{}, false
}

func sentValue(v any) string {
	if f, ok := v.(float64); ok {
		return fmt.Sprint(int64(f))
	}
	return fmt.Sprint(v)
}

func TestSpanContentCases(t *testing.T) {
	f := loadSpanContent(t)
	for _, c := range f.Cases.List {
		t.Run(c.Name, func(t *testing.T) {
			s, err := runSpanCase(t, f, c)
			var exc []sdktrace.Event
			for _, ev := range s.Events {
				if ev.Name == "exception" {
					exc = append(exc, ev)
				}
			}
			if c.Want.AbsentText != "" {
				for _, x := range spanTexts(s) {
					if strings.Contains(x, c.Want.AbsentText) {
						t.Errorf("leaked: %q", x)
					}
				}
			}
			if s.Status.Code != codes.Error {
				t.Errorf("status code %v", s.Status.Code)
			}
			switch c.Want.Status {
			case "exception_type":
				v, _ := kvGet(exc[0].Attributes, "exception.type")
				if s.Status.Description != v.AsString() {
					t.Errorf("status %q, want %q", s.Status.Description, v.AsString())
				}
			case "error_type":
				if s.Status.Description != c.ErrorType {
					t.Errorf("status %q, want %q", s.Status.Description, c.ErrorType)
				}
			case "absent":
				if s.Status.Description != "" {
					t.Errorf("status %q, want none", s.Status.Description)
				}
			case "as_set":
				want := caseStatusText(c, err)
				if c.Source == "sdk" {
					want = fmt.Sprintf("%T: %v", err, err)
				}
				if s.Status.Description != want {
					t.Errorf("status %q, want %q", s.Status.Description, want)
				}
			}
			if c.Want.ExceptionEvent {
				if len(exc) == 0 {
					t.Fatal("no exception event")
				}
				for _, ev := range exc {
					if v, ok := kvGet(ev.Attributes, "exception.type"); !ok || v.AsString() == "" {
						t.Error("exception.type lost")
					}
					for _, k := range []string{"exception.message", "exception.stacktrace"} {
						if _, ok := kvGet(ev.Attributes, k); ok {
							t.Errorf("%s kept", k)
						}
					}
				}
			}
			for _, k := range c.Want.Dropped {
				if _, ok := kvGet(s.Attributes, k); ok {
					t.Errorf("%s kept", k)
				}
			}
			for _, k := range c.Want.Kept {
				v, ok := kvGet(s.Attributes, k)
				want := c.ErrorType
				if x, sent := c.Attributes[k]; sent {
					want = sentValue(x)
				}
				if !ok || v.String() != want {
					t.Errorf("%s = %v, want %q", k, v.String(), want)
				}
			}
			if c.Event != nil {
				for _, ev := range s.Events {
					if ev.Name != c.Event.Name {
						continue
					}
					for _, k := range c.Want.EventDropped {
						if _, ok := kvGet(ev.Attributes, k); ok {
							t.Errorf("event %s kept", k)
						}
					}
					for _, k := range c.Want.EventKept {
						if v, ok := kvGet(ev.Attributes, k); !ok || v.String() != sentValue(c.Event.Attributes[k]) {
							t.Errorf("event %s = %v", k, v.String())
						}
					}
				}
			}
			if c.Want.Untouched {
				if v, _ := kvGet(exc[0].Attributes, "exception.message"); v.AsString() != err.Error() {
					t.Errorf("exception.message %q", v.AsString())
				}
			}
		})
	}
}

func sampleStub(s spanSampleJSON) tracetest.SpanStub {
	var events []sdktrace.Event
	for _, e := range s.Events {
		var kv []attribute.KeyValue
		for k, v := range e.Attributes {
			kv = append(kv, attribute.String(k, fmt.Sprint(v)))
		}
		events = append(events, sdktrace.Event{Name: e.Name, Attributes: kv})
	}
	code := codes.Unset
	if s.Status.Code == "ERROR" {
		code = codes.Error
	}
	return tracetest.SpanStub{Name: "sample", Attributes: toKV(s.Attributes), Events: events, Status: sdktrace.Status{Code: code, Description: s.Status.Description}}
}

func kvMap(kvs []attribute.KeyValue) map[string]string {
	out := map[string]string{}
	for _, kv := range kvs {
		out[string(kv.Key)] = kv.Value.String()
	}
	return out
}

func TestSpanContentSample(t *testing.T) {
	f := loadSpanContent(t)
	smp := f.sample(t)
	off := sampleStub(smp.Off)
	out := (&pipeline{captureContent: false}).applyContentRules(sampleStub(smp.On).Snapshot())
	if !reflect.DeepEqual(kvMap(out.Attributes()), kvMap(off.Attributes)) {
		t.Errorf("attributes %v, want %v", kvMap(out.Attributes()), kvMap(off.Attributes))
	}
	if len(out.Events()) != len(off.Events) {
		t.Fatalf("%d events, want %d", len(out.Events()), len(off.Events))
	}
	for i, ev := range out.Events() {
		if ev.Name != off.Events[i].Name || !reflect.DeepEqual(kvMap(ev.Attributes), kvMap(off.Events[i].Attributes)) {
			t.Errorf("event %d: %s %v, want %v", i, ev.Name, kvMap(ev.Attributes), kvMap(off.Events[i].Attributes))
		}
	}
	if out.Status() != off.Status {
		t.Errorf("status %+v, want %+v", out.Status(), off.Status)
	}
	// Content on: the very same span.
	on := &ptrSpan{sampleStub(smp.On).Snapshot()}
	if got := (&pipeline{captureContent: true, maxContentChars: 10}).applyContentRules(on); got != sdktrace.ReadOnlySpan(on) {
		t.Error("content on changed the span")
	}
}

// ptrSpan makes a span comparable by identity.
type ptrSpan struct{ sdktrace.ReadOnlySpan }

// panicSpan is a span whose events cannot be read once.
type panicSpan struct {
	sdktrace.ReadOnlySpan
	reads *int
}

func (p panicSpan) Events() []sdktrace.Event {
	*p.reads++
	if *p.reads == 1 {
		panic("boom")
	}
	return p.ReadOnlySpan.Events()
}

func TestSpanContentFailurePathHasNoStatusText(t *testing.T) {
	f := loadSpanContent(t)
	smp := f.sample(t)
	n := 0
	out := (&pipeline{captureContent: false}).applyContentRules(panicSpan{sampleStub(smp.On).Snapshot(), &n})
	if out == nil {
		t.Fatal("dropped")
	}
	if out.Status().Code != codes.Error || out.Status().Description != "" || len(out.Events()) != 0 {
		t.Errorf("status %+v events %d", out.Status(), len(out.Events()))
	}
	for _, kv := range out.Attributes() {
		if isErrorTextKey(string(kv.Key)) {
			t.Errorf("%s kept", kv.Key)
		}
	}
}

func TestSpanContentExperimentPostsTheTypeAlone(t *testing.T) {
	f := loadSpanContent(t)
	setup(t)
	machine := newStub(t)
	local := &fakeEval{prefix: "/api/obs/eval"}
	local.install(machine, false)
	mem := memInit(t, Options{NodeURL: machine.URL, CaptureContent: Bool(false)})
	task := func(context.Context, Item) (any, error) {
		return nil, errors.New("card " + f.Sentinel + " declined")
	}
	res, _ := RunExperiment(context.Background(), ExperimentOptions{Dataset: []Item{{ID: "a", Input: "x"}}, Task: task, DatasetName: "golden", Name: "e"})
	if res == nil || len(res.Items) != 1 || !strings.Contains(res.Items[0].Error, f.Sentinel) {
		t.Fatalf("the caller's own result keeps the message: %+v", res)
	}
	if len(local.results) != 1 || local.results[0]["error"] != "*errors.errorString" {
		t.Fatalf("posted %v", local.results)
	}
	Flush(context.Background())
	for _, s := range mem.GetSpans() {
		if s.Name != "experiment e" {
			continue
		}
		for _, x := range spanTexts(s) {
			if strings.Contains(x, f.Sentinel) {
				t.Errorf("leaked: %q", x)
			}
		}
		if s.Status.Description != "*errors.errorString" {
			t.Errorf("status %q", s.Status.Description)
		}
	}
}
