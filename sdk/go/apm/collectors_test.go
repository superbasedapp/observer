package apm

// The apm add-on's runner for sdk/contract/collector-cases.json: the
// sections that need the slog handler and the exporters. The others run in
// sdk/go/collectors_test.go. Both fail when a section that names Go has no
// runner.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	superbased "github.com/superbasedapp/observer/sdk/go"
	"github.com/superbasedapp/observer/sdk/go/internal/collect"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	collogpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricpb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/proto"
)

// collectorRunners names the Go runner of every section that names Go (the
// same table as the core's runner).
var collectorRunners = map[string]string{
	"options":         "core",
	"log_modes":       "core",
	"level_mapping":   "apm",
	"rate_cap":        "core",
	"dedup":           "core",
	"drop_summary":    "core",
	"self_loop_guard": "core",
	"log_record":      "apm",
	"exceptions":      "apm",
	"stacktrace_cap":  "core",
	"content":         "core",
	"destination":     "core",
	"export_refusals": "apm",
	"serverless":      "core",
	"runtime_metrics": "apm",
	"addon":           "core",
	"diagnostics":     "core",
	"install_weight":  "both",
}

func contractDir() string {
	if d := os.Getenv("SUPERBASED_CONTRACT_DIR"); d != "" {
		return d
	}
	return filepath.Join("..", "..", "contract")
}

func collectorSections(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(contractDir(), "collector-cases.json"))
	if err != nil {
		t.Skipf("sdk/contract is not present: %v", err)
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	out := map[string]json.RawMessage{}
	for k, v := range all {
		if !strings.HasPrefix(k, "_") {
			out[k] = v
		}
	}
	return out
}

func namesGo(sdks []string) bool { return sdks == nil || slices.Contains(sdks, "go") }

func sectionNamesGo(raw json.RawMessage) bool {
	var sec struct {
		SDKs []string `json:"sdks"`
	}
	_ = json.Unmarshal(raw, &sec)
	return namesGo(sec.SDKs)
}

func colField[T any](t *testing.T, name, field string) T {
	t.Helper()
	var sec map[string]json.RawMessage
	if err := json.Unmarshal(collectorSections(t)[name], &sec); err != nil {
		t.Fatalf("section %s: %v", name, err)
	}
	var out T
	if err := json.Unmarshal(sec[field], &out); err != nil {
		t.Fatalf("section %s %s: %v", name, field, err)
	}
	return out
}

// colCases is a section's cases that name Go.
func colCases[T any](t *testing.T, name string) []T {
	t.Helper()
	var out []T
	for _, r := range colField[[]json.RawMessage](t, name, "cases") {
		var head struct {
			SDKs []string `json:"sdks"`
		}
		_ = json.Unmarshal(r, &head)
		if !namesGo(head.SDKs) {
			continue
		}
		var c T
		if err := json.Unmarshal(r, &c); err != nil {
			t.Fatalf("section %s case: %v", name, err)
		}
		out = append(out, c)
	}
	return out
}

func TestCollectorSectionsHaveGoRunners(t *testing.T) {
	sections := collectorSections(t)
	for name, raw := range sections {
		runner, ok := collectorRunners[name]
		switch {
		case sectionNamesGo(raw) && !ok:
			t.Errorf("section %s names go and has no Go runner: add it to collectorRunners and run it", name)
		case !sectionNamesGo(raw) && ok:
			t.Errorf("section %s does not name go, but collectorRunners lists it (%s)", name, runner)
		}
	}
	for name := range collectorRunners {
		if _, ok := sections[name]; !ok {
			t.Errorf("collectorRunners lists %s, which collector-cases.json does not have", name)
		}
	}
}

// --- a fake gateway ------------------------------------------------------------

type reply struct {
	status  int
	body    string
	headers map[string]string
}

// gateway answers OTLP exports (200 unless told otherwise) and keeps what
// it was sent.
type gateway struct {
	srv     *httptest.Server
	mu      sync.Mutex
	bodies  map[string][][]byte
	auth    map[string][]string
	replies map[string]reply
}

func newGateway(t *testing.T) *gateway {
	g := &gateway{bodies: map[string][][]byte{}, auth: map[string][]string{}, replies: map[string]reply{}}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		g.mu.Lock()
		g.bodies[r.URL.Path] = append(g.bodies[r.URL.Path], raw)
		g.auth[r.URL.Path] = append(g.auth[r.URL.Path], r.Header.Get("Authorization"))
		rep, ok := g.replies[r.URL.Path]
		g.mu.Unlock()
		if !ok {
			rep = reply{status: 200}
			if r.URL.Path == "/v1/sdk/whoami" {
				rep.status = 404
			}
		}
		for k, v := range rep.headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(rep.status)
		_, _ = io.WriteString(w, rep.body)
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *gateway) answer(path string, r reply) {
	g.mu.Lock()
	g.replies[path] = r
	g.mu.Unlock()
}

func (g *gateway) sent(path string) [][]byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.bodies[path])
}

// logRecords decodes every log record the gateway was sent, with its scope
// and resource attributes.
type sentLog struct {
	scope    string
	resource map[string]string
	rec      *logspb.LogRecord
}

func (g *gateway) logs(t *testing.T) []sentLog {
	t.Helper()
	var out []sentLog
	for _, b := range g.sent("/v1/logs") {
		var req collogpb.ExportLogsServiceRequest
		if err := proto.Unmarshal(b, &req); err != nil {
			t.Fatalf("decode /v1/logs: %v", err)
		}
		for _, rl := range req.ResourceLogs {
			res := map[string]string{}
			for _, kv := range rl.GetResource().GetAttributes() {
				res[kv.Key] = kv.Value.GetStringValue()
			}
			for _, sl := range rl.ScopeLogs {
				for _, r := range sl.LogRecords {
					out = append(out, sentLog{scope: sl.GetScope().GetName(), resource: res, rec: r})
				}
			}
		}
	}
	return out
}

func attrMap(kvs []*commonpb.KeyValue) map[string]*commonpb.AnyValue {
	m := map[string]*commonpb.AnyValue{}
	for _, kv := range kvs {
		m[kv.Key] = kv.Value
	}
	return m
}

// --- the core, isolated -------------------------------------------------------

// isolate clears the SDK's environment and stops the SDK after the test.
func isolate(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "SUPERBASED_") || strings.HasPrefix(k, "OTEL_") {
			t.Setenv(k, "")
			_ = os.Unsetenv(k)
		}
	}
	t.Setenv("SUPERBASED_DISCOVER", "0")
	t.Setenv(superbased.EnvCredentialFile, filepath.Join(t.TempDir(), "no-sdk-credential"))
	superbased.SetLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() {
		superbased.Shutdown(context.Background())
		superbased.SetLogger(nil)
	})
}

// initOnline starts the SDK against g with o's collector options.
func initOnline(t *testing.T, g *gateway, o superbased.Options) {
	t.Helper()
	o.Destination, o.OrgURL, o.APIKey = superbased.DestinationOnline, g.srv.URL, "ik_1.s"
	if _, err := superbased.Init(context.Background(), o); err != nil {
		t.Fatal(err)
	}
}

func flush(t *testing.T) {
	t.Helper()
	if !superbased.Flush(context.Background()) {
		t.Log("Flush reported a failure")
	}
}

// sampledContext is a context whose span is valid and sampled.
func sampledContext() context.Context {
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: trace.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		SpanID:  trace.SpanID{1, 2, 3, 4, 5, 6, 7, 8}, TraceFlags: trace.FlagsSampled,
	})
	return trace.ContextWithSpanContext(context.Background(), sc)
}

// traceContext is a context in sampled trace n (a trace id of its own).
func traceContext(n int) context.Context {
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: trace.TraceID{0x0b, byte(n + 1)},
		SpanID:  trace.SpanID{1, 2, 3, 4, 5, 6, 7, 8}, TraceFlags: trace.FlagsSampled,
	})
	return trace.ContextWithSpanContext(context.Background(), sc)
}

// Ruling L-495 7: 20 sampled traces in one minute each log the same line,
// the same error and the same recovered panic through slog and
// RecordPanic; every record arrives, in its trace, and nothing is dropped
// (the core's contract cases cover a repeat inside one trace).
func TestSameLineOncePerTrace(t *testing.T) {
	isolate(t)
	g := newGateway(t)
	initOnline(t, g, superbased.Options{Logs: "trace"})
	logger := slog.New(Handler(nil))
	for i := range 20 {
		ctx := traceContext(i)
		logger.InfoContext(ctx, "question received")
		logger.ErrorContext(ctx, "lookup failed", "err", fmt.Errorf("no row %d", i))
		func() {
			defer func() {
				if v := recover(); v != nil {
					RecordPanic(ctx, v)
				}
			}()
			panic(errors.New("boom"))
		}()
	}
	flush(t)
	traces := map[string]map[string]bool{}
	for _, r := range g.logs(t) {
		if r.scope == collect.SummaryScope {
			t.Errorf("a drop summary was sent: %s", r.rec.GetBody().GetStringValue())
			continue
		}
		body := r.rec.GetBody().GetStringValue()
		if traces[body] == nil {
			traces[body] = map[string]bool{}
		}
		traces[body][hex.EncodeToString(r.rec.TraceId)] = true
	}
	for _, body := range []string{"question received", "lookup failed", "panic: boom"} {
		if n := len(traces[body]); n != 20 {
			t.Errorf("%q: sent in %d traces, want 20", body, n)
		}
	}
	if d := superbased.GetDiagnostics().LogsDropped; d[collect.DropDuplicate] != 0 || d[collect.DropRateCap] != 0 {
		t.Errorf("dropped %v, want none", d)
	}
}

// --- level_mapping ---------------------------------------------------------------

func TestCollectorLevelMappingCases(t *testing.T) {
	type row struct {
		SDK          string `json:"sdk"`
		Logger       string `json:"logger"`
		Level        string `json:"level"`
		Severity     int    `json:"severity"`
		SeverityText string `json:"severity_text"`
	}
	levels := map[string]slog.Level{"DEBUG": slog.LevelDebug, "INFO": slog.LevelInfo, "WARN": slog.LevelWarn, "ERROR": slog.LevelError}
	n := 0
	for _, r := range colField[[]row](t, "level_mapping", "rows") {
		if r.SDK != "go" {
			continue
		}
		n++
		l, ok := levels[r.Level]
		if !ok || r.Logger != "slog" {
			t.Fatalf("unknown Go level row %+v", r)
		}
		if got := severity(l); got != r.Severity {
			t.Errorf("%s: severity %d, want %d", r.Level, got, r.Severity)
		}
		if got := l.String(); got != r.SeverityText {
			t.Errorf("%s: severity_text %q, want %q", r.Level, got, r.SeverityText)
		}
	}
	if n == 0 {
		t.Fatal("no Go rows")
	}
	// A level not listed: slog level + 9, clamped to 1..24.
	for l, want := range map[slog.Level]int{-20: 1, -8: 1, -2: 7, 2: 11, 12: 21, 15: 24, 40: 24} {
		if got := severity(l); got != want {
			t.Errorf("level %d: severity %d, want %d", l, got, want)
		}
	}
}

// --- log_record ------------------------------------------------------------------

func TestCollectorLogRecordCases(t *testing.T) {
	type tc struct {
		Name       string `json:"name"`
		Attributes bool   `json:"log_attributes"`
		Record     struct {
			Logger   string            `json:"logger"`
			Severity int               `json:"severity"`
			Message  string            `json:"message"`
			Extras   map[string]string `json:"extras"`
			Span     string            `json:"span"`
		} `json:"record"`
		Want struct {
			Scope   string            `json:"scope_name"`
			Body    string            `json:"body"`
			TraceID bool              `json:"has_trace_id"`
			Subset  string            `json:"attribute_keys_subset_of"`
			Absent  []string          `json:"absent_attributes"`
			Present map[string]string `json:"present_attributes"`
		} `json:"want"`
	}
	allowed := colField[[]string](t, "log_record", "allowed_attributes")
	if !slices.Equal(allowed, collect.AllowedAttributes) {
		t.Errorf("allowed attributes: contract %v, Go %v", allowed, collect.AllowedAttributes)
	}
	queue := colField[struct {
		Max   int   `json:"max_queue_size"`
		Batch int   `json:"max_export_batch_size"`
		Delay int64 `json:"schedule_delay_ms"`
	}](t, "log_record", "queue")
	if queue.Max != collect.MaxQueueSize || queue.Batch != collect.MaxExportBatchSize || queue.Delay != collect.ScheduleDelay.Milliseconds() {
		t.Errorf("queue: contract %+v differs from Go's", queue)
	}
	forbidden := colField[[]string](t, "runtime_metrics", "forbidden_resource_attributes")
	for _, c := range colCases[tc](t, "log_record") {
		t.Run(c.Name, func(t *testing.T) {
			isolate(t)
			t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "process.command_line=secret,deployment.environment.name=test")
			g := newGateway(t)
			attrs := c.Attributes
			initOnline(t, g, superbased.Options{Logs: "errors", LogAttributes: &attrs, ServiceName: "checkout"})
			logger := slog.New(Handler(nil, WithName(c.Record.Logger)))
			ctx := context.Background()
			if c.Record.Span == "sampled" {
				ctx = sampledContext()
			}
			var args []any
			for k, v := range c.Record.Extras {
				args = append(args, k, v)
			}
			logger.Log(ctx, slog.Level(c.Record.Severity-9), c.Record.Message, args...)
			flush(t)
			recs := g.logs(t)
			if len(recs) != 1 {
				t.Fatalf("%d records sent, want 1", len(recs))
			}
			r := recs[0]
			if r.scope != c.Want.Scope || r.rec.GetBody().GetStringValue() != c.Want.Body {
				t.Errorf("scope %q body %q", r.scope, r.rec.GetBody().GetStringValue())
			}
			if (len(r.rec.TraceId) == 16) != c.Want.TraceID {
				t.Errorf("trace id %x, want present %v", r.rec.TraceId, c.Want.TraceID)
			}
			if int(r.rec.SeverityNumber) != c.Record.Severity || r.rec.SeverityText != "ERROR" {
				t.Errorf("severity %d %q", r.rec.SeverityNumber, r.rec.SeverityText)
			}
			if r.rec.TimeUnixNano == 0 || r.rec.ObservedTimeUnixNano == 0 || r.rec.EventName != "" {
				t.Errorf("time %d observed %d event name %q", r.rec.TimeUnixNano, r.rec.ObservedTimeUnixNano, r.rec.EventName)
			}
			got := attrMap(r.rec.Attributes)
			if c.Want.Subset == "allowed_attributes" {
				for k := range got {
					if !slices.Contains(allowed, k) {
						t.Errorf("attribute %s is not an allowed attribute", k)
					}
				}
			}
			for _, k := range c.Want.Absent {
				if _, ok := got[k]; ok {
					t.Errorf("attribute %s was sent", k)
				}
			}
			for k, v := range c.Want.Present {
				if got[k].GetStringValue() != v {
					t.Errorf("attribute %s = %v, want %q", k, got[k], v)
				}
			}
			if r.resource["service.instance.id"] == "" || r.resource["service.name"] != "checkout" || r.resource["deployment.environment.name"] != "test" {
				t.Errorf("resource %v", r.resource)
			}
			for _, k := range forbidden {
				if _, ok := r.resource[k]; ok {
					t.Errorf("the resource carries %s", k)
				}
			}
			if auth := g.auth["/v1/logs"]; len(auth) == 0 || auth[0] != "Bearer ik_1.s" {
				t.Errorf("logs were sent with Authorization %q", auth)
			}
		})
	}
}

// --- exceptions --------------------------------------------------------------------

// openConfig fails with an *fs.PathError (the Go sample's type).
func openConfig() error {
	_, err := os.Open(filepath.Join(os.TempDir(), "superbased-no-such-dir", "app.yaml"))
	return err
}

// logConfigError logs the error from a known line.
func logConfigError(logger *slog.Logger, err error) (line int) {
	_, _, line, _ = runtime.Caller(0)
	logger.Error("load config", "err", err)
	return line + 1
}

func TestCollectorExceptionsCases(t *testing.T) {
	type sample struct {
		Name  string         `json:"name"`
		SDK   string         `json:"sdk"`
		Attrs map[string]any `json:"attributes"`
		Want  struct {
			Type        string `json:"type"`
			FrameSource string `json:"frame_source"`
			StackState  string `json:"stack_state"`
		} `json:"want"`
	}
	var goSamples []sample
	for _, s := range colField[[]sample](t, "exceptions", "samples") {
		if s.SDK == "go" {
			goSamples = append(goSamples, s)
		}
	}
	if len(goSamples) == 0 {
		t.Fatal("no Go exception sample")
	}
	for _, s := range goSamples {
		t.Run(s.Name, func(t *testing.T) {
			isolate(t)
			g := newGateway(t)
			initOnline(t, g, superbased.Options{Logs: "errors"})
			err := openConfig()
			var pe *fs.PathError
			if !errors.As(err, &pe) {
				t.Fatalf("openConfig: %v", err)
			}
			line := logConfigError(slog.New(Handler(nil)), err)
			flush(t)
			recs := g.logs(t)
			if len(recs) != 1 {
				t.Fatalf("%d records sent", len(recs))
			}
			got := attrMap(recs[0].rec.Attributes)
			if got["exception.type"].GetStringValue() != s.Want.Type || got["exception.message"].GetStringValue() != err.Error() {
				t.Errorf("exception %v %v, want type %s", got["exception.type"], got["exception.message"], s.Want.Type)
			}
			if _, ok := got["exception.stacktrace"]; ok != (s.Want.StackState != "absent") {
				t.Errorf("stack trace sent %v, want stack state %s", ok, s.Want.StackState)
			}
			if s.Want.FrameSource == "code_attributes" {
				fn := got["code.function.name"].GetStringValue()
				file := got["code.file.path"].GetStringValue()
				ln, isInt := got["code.line.number"].GetValue().(*commonpb.AnyValue_IntValue)
				if !strings.HasSuffix(fn, ".logConfigError") || filepath.Base(file) != "collectors_test.go" || !isInt || int(ln.IntValue) != line {
					t.Errorf("code location %q %q %v, want logConfigError in collectors_test.go:%d", fn, file, got["code.line.number"], line)
				}
				// The sample's own attributes carry the same keys and kinds.
				for _, k := range []string{"code.function.name", "code.file.path", "code.line.number"} {
					if _, ok := s.Attrs[k]; !ok {
						t.Errorf("the sample has no %s", k)
					}
				}
			}
		})
	}
}

// goTopFrame is the innermost frame obslog's Go rule reads from a stack: the
// first function line, then its file line, skipping runtime frames.
var goFileLine = regexp.MustCompile(`^\t(.+\.go):(\d+)(?: \+0x[0-9a-f]+)?\s*$`)

func goTopFrame(stack string) (fn, file string, line int) {
	lines := strings.Split(stack, "\n")
	for i := 1; i < len(lines); i++ {
		m := goFileLine.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		f := lines[i-1]
		if j := strings.LastIndex(f, "("); j > 0 {
			f = f[:j]
		}
		if strings.HasPrefix(f, "runtime.") || strings.HasPrefix(f, "runtime/debug.") || f == "panic" {
			continue
		}
		n, _ := strconv.Atoi(m[2])
		return f, m[1], n
	}
	return "", "", 0
}

// charge panics.
// charge panics with an argument on its frame: the stack sent must not
// carry it.
//
//go:noinline
func charge(cents int) {
	if cents > 0 {
		panic(errors.New("card declined"))
	}
}

func TestRecordPanicGroupsOnThePanickingFrame(t *testing.T) {
	isolate(t)
	g := newGateway(t)
	initOnline(t, g, superbased.Options{Logs: "errors"})
	func() {
		defer func() {
			if v := recover(); v != nil {
				RecordPanic(context.Background(), v)
			}
		}()
		charge(4217)
	}()
	flush(t)
	recs := g.logs(t)
	if len(recs) != 1 {
		t.Fatalf("%d records sent", len(recs))
	}
	got := attrMap(recs[0].rec.Attributes)
	if got["exception.type"].GetStringValue() != "*errors.errorString" || got["exception.message"].GetStringValue() != "card declined" {
		t.Errorf("exception %v %v", got["exception.type"], got["exception.message"])
	}
	if recs[0].rec.GetBody().GetStringValue() != "panic: card declined" || recs[0].rec.SeverityNumber != 17 {
		t.Errorf("body %q severity %d", recs[0].rec.GetBody().GetStringValue(), recs[0].rec.SeverityNumber)
	}
	stack := got["exception.stacktrace"].GetStringValue()
	fn, file, _ := goTopFrame(stack)
	if !strings.HasSuffix(fn, ".charge") || filepath.Base(file) != "collectors_test.go" {
		t.Errorf("top frame %s %s, want charge:\n%s", fn, file, stack)
	}
	if strings.Contains(stack, "apm.RecordPanic(") || strings.Contains(stack, "runtime/debug.Stack") {
		t.Errorf("the stack keeps the SDK's own frames:\n%s", stack)
	}
	if strings.Contains(stack, "0x1079") || !strings.Contains(stack, ".charge(...)") {
		t.Errorf("the stack carries charge's argument (4217 is 0x1079):\n%s", stack)
	}
}

// With capture content off, a recovered panic's value is in neither the
// body, the attributes nor the stack, and the frames still group it; slog
// attributes stay home even with LogAttributes on (ruling L-494).
func TestContentOffRecordPanicAndSlogCarryNoValue(t *testing.T) {
	const sentinel = "SENTINEL-4242"
	off, on := false, true
	for _, v := range []any{
		errors.New("card " + sentinel + " declined"),
		"card " + sentinel + "\nmain.fake()\n\t/srv/app/" + sentinel + ".go:1 +0x1d",
		struct{ Card string }{sentinel},
	} {
		t.Run(fmt.Sprintf("%T", v), func(t *testing.T) {
			isolate(t)
			g := newGateway(t)
			initOnline(t, g, superbased.Options{Logs: "errors", CaptureContent: &off, LogAttributes: &on})
			func() {
				defer func() {
					if r := recover(); r != nil {
						RecordPanic(context.Background(), r)
					}
				}()
				panicWith(4217, v)
			}()
			slog.New(Handler(nil, WithName("billing"))).Error("charge failed "+sentinel, "customer", "a@"+sentinel, "order", 42)
			flush(t)
			recs := g.logs(t)
			if len(recs) != 2 {
				t.Fatalf("%T: %d records sent", v, len(recs))
			}
			for _, r := range recs {
				if r.rec.GetBody() != nil && r.rec.GetBody().GetStringValue() != "" {
					t.Errorf("%T: body %q sent", v, r.rec.GetBody().GetStringValue())
				}
				for _, kv := range r.rec.Attributes {
					if !slices.Contains(collect.AllowedAttributes, kv.Key) {
						t.Errorf("%T: extra %s sent", v, kv.Key)
					}
					if strings.Contains(kv.Key+"="+kv.Value.GetStringValue(), sentinel) {
						t.Errorf("%T: %s=%q carries the value", v, kv.Key, kv.Value.GetStringValue())
					}
				}
			}
			got := attrMap(recs[0].rec.Attributes)
			if got["exception.type"].GetStringValue() != fmt.Sprintf("%T", v) || got["exception.message"] != nil {
				t.Errorf("%T: exception %v %v", v, got["exception.type"], got["exception.message"])
			}
			fn, file, _ := goTopFrame(got["exception.stacktrace"].GetStringValue())
			if !strings.HasSuffix(fn, ".panicWith") || filepath.Base(file) != "collectors_test.go" {
				t.Errorf("%T: top frame %s %s", v, fn, file)
			}
		})
	}
}

// panicWith panics with v, an argument on its frame.
//
//go:noinline
func panicWith(cents int, v any) {
	if cents > 0 {
		panic(v)
	}
}

func TestPanicStackWithoutAPanicFrame(t *testing.T) {
	stack := "goroutine 7 [running]:\nruntime/debug.Stack()\n\t/go/src/runtime/debug/stack.go:26 +0x5e\n" +
		apmPackage + "RecordPanic({0x1, 0x2})\n\t/m/apm/panic.go:40 +0x1\nmain.worker()\n\t/srv/app/w.go:9 +0x2\n" +
		"main.(*Pool).run(0xc000012345, {0x4b2f3a, 0x5})\n\t/srv/app/p.go:3 +0x3\ncreated by main.main in goroutine 1\n\t/srv/app/main.go:5 +0x4\n"
	got := panicStack(stack)
	want := "goroutine 7 [running]:\nmain.worker()\n\t/srv/app/w.go:9 +0x2\n" +
		"main.(*Pool).run(...)\n\t/srv/app/p.go:3 +0x3\ncreated by main.main in goroutine 1\n\t/srv/app/main.go:5 +0x4\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// --- export_refusals -------------------------------------------------------------

// msClock is a clock that moves only when told.
type msClock struct {
	mu   sync.Mutex
	base time.Time
	ms   int64
}

func (c *msClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.base.Add(time.Duration(c.ms) * time.Millisecond)
}

func (c *msClock) advance(ms int64) {
	c.mu.Lock()
	c.ms += ms
	c.mu.Unlock()
}

// startDirect starts the add-on against g as the core would, logs and/or
// metrics, on clock.
func startDirect(t *testing.T, g *gateway, logs, metrics bool, clock *msClock) (*running, *collect.Engine, *collect.Status) {
	t.Helper()
	state := func(on bool) string {
		if on {
			return collect.StateOn
		}
		return collect.StateOff
	}
	status := collect.NewStatus(state(logs), state(metrics), nil)
	var engine *collect.Engine
	if logs {
		engine = collect.NewEngine(collect.EngineConfig{
			Mode: collect.LogsErrors, Floor: collect.SeverityError, Rate: 100, CaptureContent: true,
			SelfMessagePrefixes: collect.GoSelfMessagePrefixes, Now: clock.now,
		}, status)
	}
	r, err := addon{}.Start(context.Background(), collect.Config{
		Logs: logs, Metrics: metrics,
		LogsURL: g.srv.URL + "/v1/logs", MetricsURL: g.srv.URL + "/v1/metrics",
		Headers:  map[string]string{"Authorization": "Bearer ik_1.s"},
		Resource: nil, ServiceName: "svc", ExportTimeout: 2 * time.Second, ShutdownTimeout: 2 * time.Second,
		MetricsInterval: time.Hour, Engine: engine, Status: status,
		Logf:            func(slog.Level, string, ...any) {},
		NotePlanRefusal: func(string, int, []byte, http.Header) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Shutdown(context.Background()) })
	return r.(*running), engine, status
}

func TestCollectorExportRefusalsCases(t *testing.T) {
	type tc struct {
		Name    string            `json:"name"`
		Signal  string            `json:"signal"`
		Status  int               `json:"status"`
		Headers map[string]string `json:"headers"`
		Body    json.RawMessage   `json:"body"`
		Now     string            `json:"now"`
		Then    int               `json:"then_records_within_pause"`
		Advance int64             `json:"advance_ms"`
		Want    struct {
			State     string `json:"state"`
			PausedFor *int64 `json:"paused_for_ms"`
			Warnings  *int   `json:"warnings"`
			Paused    *int64 `json:"paused"`
			Traces    *bool  `json:"traces_affected"`
		} `json:"want"`
	}
	if code := colField[string](t, "export_refusals", "logs_quota_code"); code != collect.LogsQuotaCode {
		t.Errorf("logs quota code: contract %s, Go %s", code, collect.LogsQuotaCode)
	}
	for _, c := range colCases[tc](t, "export_refusals") {
		t.Run(c.Name, func(t *testing.T) {
			g := newGateway(t)
			clock := &msClock{base: time.Now()}
			if c.Now != "" {
				base, err := time.Parse(time.RFC3339, c.Now)
				if err != nil {
					t.Fatal(err)
				}
				clock.base = base
			}
			path := "/v1/" + c.Signal
			g.answer(path, reply{status: c.Status, body: string(c.Body), headers: c.Headers})
			logs := c.Signal == collect.SignalLogs
			r, engine, status := startDirect(t, g, logs, !logs, clock)
			if logs {
				slog.New(Handler(nil)).Error("charge failed")
			}
			_ = r.Flush(context.Background())
			if n := len(g.sent(path)); n != 1 {
				t.Fatalf("%d exports reached the gateway, want 1", n)
			}
			for i := range c.Then {
				slog.New(Handler(nil)).Error(fmt.Sprintf("during the pause %d", i))
			}
			if c.Advance > 0 {
				clock.advance(c.Advance)
				engine.Paused()
			}
			if got := status.State(c.Signal); got != c.Want.State {
				t.Errorf("state %s, want %s", got, c.Want.State)
			}
			snap := status.Snapshot()
			if c.Want.Warnings != nil && len(snap.Warnings) != *c.Want.Warnings {
				t.Errorf("warnings %q, want %d", snap.Warnings, *c.Want.Warnings)
			}
			if c.Want.PausedFor != nil {
				if got := engine.PausedUntil().Sub(clock.now()).Milliseconds(); got != *c.Want.PausedFor {
					t.Errorf("paused for %d ms, want %d", got, *c.Want.PausedFor)
				}
			}
			if c.Want.Paused != nil && snap.LogsDropped[collect.DropPaused] != *c.Want.Paused {
				t.Errorf("paused drops %d, want %d", snap.LogsDropped[collect.DropPaused], *c.Want.Paused)
			}
			if snap.LogsFailedExports != 0 || snap.MetricsFailedExports != 0 {
				t.Errorf("a refusal counted as a failed export: %+v", snap)
			}
			// While refused or paused nothing more is sent.
			if c.Want.State != collect.StateOn {
				if logs {
					slog.New(Handler(nil)).Error("after")
				}
				_ = r.Flush(context.Background())
				if n := len(g.sent(path)); n != 1 {
					t.Errorf("%d exports reached the gateway after the refusal, want 1", n)
				}
			}
		})
	}
}

// TestRefusalLeavesTraces: a refused log export changes nothing for traces
// (contract export_refusals traces_affected false), through Init.
func TestRefusalLeavesTraces(t *testing.T) {
	for _, rep := range []reply{
		{status: 403, body: `{"error":"forbidden"}`},
		{status: 429, body: `{"error":"planea_logs_quota_exceeded"}`, headers: map[string]string{"Retry-After": "3600"}},
	} {
		t.Run(strconv.Itoa(rep.status), func(t *testing.T) {
			isolate(t)
			g := newGateway(t)
			g.answer("/v1/logs", rep)
			initOnline(t, g, superbased.Options{Logs: "errors"})
			slog.New(Handler(nil)).Error("charge failed")
			flush(t)
			_, sp := otel.Tracer("test").Start(context.Background(), "after the refusal")
			sp.End()
			flush(t)
			d := superbased.GetDiagnostics()
			if d.Collectors["logs"] == collect.StateOn || len(g.sent("/v1/traces")) == 0 || d.ExportedSpans == 0 || d.FailedExports != 0 {
				t.Errorf("logs %s, trace exports %d, exported spans %d, failed %d",
					d.Collectors["logs"], len(g.sent("/v1/traces")), d.ExportedSpans, d.FailedExports)
			}
		})
	}
}

// TestPlanRefusalIsHandledAsForTraces: a refusal the plan-refusal parser
// reads goes to the core's handler and counts a failed export; the state
// stays on.
func TestPlanRefusalIsHandledAsForTraces(t *testing.T) {
	isolate(t)
	g := newGateway(t)
	g.answer("/v1/logs", reply{status: 403, body: `{"error":"plan_required","message":"AI Apps ingest is not in this plan","upgrade_url":"https://app.example.com/upgrade"}`})
	initOnline(t, g, superbased.Options{Logs: "errors"})
	slog.New(Handler(nil)).Error("charge failed")
	flush(t)
	d := superbased.GetDiagnostics()
	if d.Collectors["logs"] != collect.StateOn || d.LogsFailedExports != 1 || d.PlanRefusal == nil {
		t.Errorf("logs %s, failed %d, plan refusal %v", d.Collectors["logs"], d.LogsFailedExports, d.PlanRefusal)
	}
}

// --- runtime_metrics --------------------------------------------------------------

func TestCollectorRuntimeMetrics(t *testing.T) {
	type emit struct {
		Metric     string            `json:"metric"`
		Unit       string            `json:"unit"`
		Instrument string            `json:"instrument"`
		Attributes map[string]string `json:"attributes"`
		Platforms  []string          `json:"platforms"`
	}
	emits := colField[map[string][]emit](t, "runtime_metrics", "emits")["go"]
	forbidden := colField[[]string](t, "runtime_metrics", "forbidden_resource_attributes")
	if got := colField[string](t, "runtime_metrics", "temporality"); got != "cumulative" {
		t.Fatalf("temporality %s", got)
	}
	if got := colField[string](t, "runtime_metrics", "instance_attribute"); got != instanceKey {
		t.Fatalf("instance attribute %s", got)
	}
	for _, k := range forbidden {
		if !forbiddenResourceKeys[attribute.Key(k)] {
			t.Errorf("%s is not dropped from the resource", k)
		}
	}
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE", "delta")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "process.command_line=secret --token x,process.owner=root")
	t.Setenv("OTEL_GO_X_DEPRECATED_RUNTIME_METRICS", "true")
	// go.memory.limit is reported only when a limit is set (GOMEMLIMIT).
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(8 << 30))
	g := newGateway(t)
	r, _, status := startDirect(t, g, false, true, &msClock{base: time.Now()})
	// Two collections, so the cumulative points have a start and a value.
	_ = r.Flush(context.Background())
	_ = r.Flush(context.Background())
	bodies := g.sent("/v1/metrics")
	if len(bodies) == 0 {
		t.Fatal("no metrics export")
	}
	var req colmetricpb.ExportMetricsServiceRequest
	if err := proto.Unmarshal(bodies[len(bodies)-1], &req); err != nil {
		t.Fatal(err)
	}
	got := map[string]*metricspb.Metric{}
	for _, rm := range req.ResourceMetrics {
		res := attrMap(rm.GetResource().GetAttributes())
		if res[instanceKey].GetStringValue() == "" {
			t.Errorf("the resource has no %s", instanceKey)
		}
		for _, k := range forbidden {
			if _, ok := res[k]; ok {
				t.Errorf("the resource carries %s", k)
			}
		}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if _, dup := got[m.Name]; dup {
					t.Errorf("%s is exported twice", m.Name)
				}
				got[m.Name] = m
			}
		}
	}
	want := map[string]emit{}
	for _, e := range emits {
		if len(e.Platforms) > 0 && !slices.Contains(e.Platforms, runtime.GOOS) {
			continue
		}
		want[e.Metric] = e
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("%s is exported but not in runtime_metrics.emits.go", name)
		}
		if strings.HasPrefix(name, "system.") {
			t.Errorf("a host-wide metric %s", name)
		}
	}
	for name, e := range want {
		m, ok := got[name]
		if !ok {
			t.Errorf("%s is not exported", name)
			continue
		}
		if m.Unit != e.Unit {
			t.Errorf("%s unit %q, want %q", name, m.Unit, e.Unit)
		}
		sum := m.GetSum()
		if e.Instrument != "sum" || sum == nil {
			t.Errorf("%s is not a sum", name)
			continue
		}
		if sum.AggregationTemporality != metricspb.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE {
			t.Errorf("%s temporality %v", name, sum.AggregationTemporality)
		}
		if !hasPointWith(sum.DataPoints, e.Attributes) {
			t.Errorf("%s has no point with %v", name, e.Attributes)
		}
	}
	if snap := status.Snapshot(); snap.MetricsExports == 0 || snap.MetricsFailedExports != 0 {
		t.Errorf("metrics exports %d failed %d", snap.MetricsExports, snap.MetricsFailedExports)
	}
}

func hasPointWith(points []*metricspb.NumberDataPoint, want map[string]string) bool {
	for _, p := range points {
		attrs := attrMap(p.Attributes)
		ok := true
		for k, v := range want {
			if attrs[k].GetStringValue() != v {
				ok = false
			}
		}
		if ok {
			return true
		}
	}
	return false
}
