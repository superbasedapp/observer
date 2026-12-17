package superbased

// The Go core's runner for sdk/contract/collector-cases.json. The sections
// the core owns run here; the ones that need the apm add-on's slog handler
// and exporters run in sdk/go/apm/collectors_test.go. Both fail when a
// section that names Go has no runner.

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/superbasedapp/observer/sdk/go/internal/collect"
)

// collectorRunners names the Go runner of every section that names Go:
// core (this file), apm (sdk/go/apm/collectors_test.go) or both.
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

// collectorSections is every section of collector-cases.json.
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

// colSection is one section's fields.
func colSection(t *testing.T, name string) map[string]json.RawMessage {
	t.Helper()
	raw, ok := collectorSections(t)[name]
	if !ok {
		t.Fatalf("collector-cases.json has no section %s", name)
	}
	var sec map[string]json.RawMessage
	if err := json.Unmarshal(raw, &sec); err != nil {
		t.Fatalf("section %s: %v", name, err)
	}
	return sec
}

// colField decodes one field of a section into T.
func colField[T any](t *testing.T, name, field string) T {
	t.Helper()
	var out T
	raw, ok := colSection(t, name)[field]
	if !ok {
		t.Fatalf("section %s has no %s", name, field)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("section %s %s: %v", name, field, err)
	}
	return out
}

// colCases is a section's cases that name Go (a case may narrow the
// section's sdks with its own).
func colCases[T any](t *testing.T, name string) []T {
	t.Helper()
	var raws []json.RawMessage
	if err := json.Unmarshal(colSection(t, name)["cases"], &raws); err != nil {
		t.Fatalf("section %s cases: %v", name, err)
	}
	var out []T
	for _, r := range raws {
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

// --- options ----------------------------------------------------------------

// collectorOptions maps a case's neutral args onto Options.
func collectorOptions(t *testing.T, args map[string]any) Options {
	t.Helper()
	var o Options
	for k, v := range args {
		switch k {
		case "logs":
			o.Logs = v.(string)
		case "log_level":
			o.LogLevel = v.(string)
		case "log_rate":
			n := int(v.(float64))
			o.LogRate = &n
		case "log_body_max_chars":
			n := int(v.(float64))
			o.LogBodyMaxChars = &n
		case "log_attributes":
			b := v.(bool)
			o.LogAttributes = &b
		case "metrics":
			o.Metrics = v.(string)
		case "metrics_interval_ms":
			o.MetricsInterval = time.Duration(v.(float64)) * time.Millisecond
		default:
			t.Fatalf("unknown collector arg %s", k)
		}
	}
	return o
}

func TestCollectorOptionsCases(t *testing.T) {
	type tc struct {
		Name string                     `json:"name"`
		Args map[string]any             `json:"args"`
		Env  map[string]string          `json:"env"`
		Want map[string]json.RawMessage `json:"want"`
	}
	names := colField[map[string]int](t, "options", "level_names")
	for name, sev := range names {
		if got, ok := collect.ParseLevel(name); !ok || got != sev {
			t.Errorf("level %s: got %d %v, want %d", name, got, ok, sev)
		}
	}
	if len(collect.LevelNames()) != len(names) {
		t.Errorf("level names: Go has %v, the contract %v", collect.LevelNames(), names)
	}
	for _, c := range colCases[tc](t, "options") {
		t.Run(c.Name, func(t *testing.T) {
			s, err := resolveSettings(mapEnv(c.Env), collectorOptions(t, c.Args))
			if _, wantErr := c.Want["error"]; wantErr {
				if err == nil {
					t.Fatal("want an error, got none")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]any{
				"logs": s.Logs, "logs_source": s.LogsSource, "log_floor": s.LogFloor,
				"metrics": s.Metrics, "metrics_source": s.MetricsSource,
				"log_rate": s.LogRate, "log_burst": s.LogBurst, "log_body_max_chars": s.LogBodyMaxChars,
				"log_attributes": s.LogAttributes, "metrics_interval_ms": s.MetricsInterval.Milliseconds(),
			}
			for k, raw := range c.Want {
				if k == "warnings" {
					var vars []string
					_ = json.Unmarshal(raw, &vars)
					checkWarningsName(t, s.collectorWarnings, vars)
					continue
				}
				g, ok := got[k]
				if !ok {
					t.Fatalf("unknown want key %s", k)
				}
				if !jsonEqual(g, raw) {
					t.Errorf("%s: got %v, want %s", k, g, raw)
				}
			}
		})
	}
}

// checkWarningsName: one warning per variable, each naming it.
func checkWarningsName(t *testing.T, warnings, vars []string) {
	t.Helper()
	if len(warnings) != len(vars) {
		t.Fatalf("warnings %q, want one each for %v", warnings, vars)
	}
	for _, v := range vars {
		if !slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, v) }) {
			t.Errorf("no warning names %s: %q", v, warnings)
		}
	}
}

func jsonEqual(got any, want json.RawMessage) bool {
	g, _ := json.Marshal(got)
	var a, b any
	_ = json.Unmarshal(g, &a)
	_ = json.Unmarshal(want, &b)
	return fmt.Sprint(a) == fmt.Sprint(b)
}

// --- the engine on a fake clock ------------------------------------------------

// msClock is a clock at ms milliseconds after a fixed start.
type msClock struct {
	mu sync.Mutex
	ms int64
}

func (c *msClock) set(ms int64) {
	c.mu.Lock()
	c.ms = ms
	c.mu.Unlock()
}

func (c *msClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Unix(1_800_000_000, 0).Add(time.Duration(c.ms) * time.Millisecond)
}

// testEngine is an engine with logs on (unless mode is off) on a fake clock.
func testEngine(cfg collect.EngineConfig) (*collect.Engine, *collect.Status, *msClock) {
	clock := &msClock{}
	cfg.Now = clock.now
	cfg.SelfMessagePrefixes = collect.GoSelfMessagePrefixes // as startCollectors sets it
	if cfg.Mode == "" {
		cfg.Mode = collect.LogsAll
	}
	if cfg.Floor == 0 && cfg.Mode != collect.LogsOff {
		cfg.Floor = collect.DefaultFloor(cfg.Mode)
	}
	state := collect.StateOn
	if cfg.Mode == collect.LogsOff {
		state = collect.StateOff
	}
	status := collect.NewStatus(state, collect.StateOff, nil)
	return collect.NewEngine(cfg, status), status, clock
}

func spanFrom(s string) collect.Span {
	switch s {
	case "sampled":
		return collect.SpanSampled
	case "unsampled":
		return collect.SpanUnsampled
	}
	return collect.SpanNone
}

func TestCollectorLogModesCases(t *testing.T) {
	type tc struct {
		Mode     string `json:"mode"`
		LogLevel string `json:"log_level"`
		Severity int    `json:"severity"`
		Span     string `json:"span"`
		Want     string `json:"want"`
	}
	for _, m := range colField[[]struct {
		Mode  string `json:"mode"`
		Floor *int   `json:"default_floor"`
	}](t, "log_modes", "modes") {
		want := 0
		if m.Floor != nil {
			want = *m.Floor
		}
		if got := collect.DefaultFloor(m.Mode); got != want {
			t.Errorf("mode %s default floor: got %d, want %d", m.Mode, got, want)
		}
	}
	for i, c := range colCases[tc](t, "log_modes") {
		res, err := collect.Resolve(collect.Args{Logs: c.Mode, LogLevel: c.LogLevel}, func(string) (string, bool) { return "", false })
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		e, _, _ := testEngine(collect.EngineConfig{Mode: res.Logs, Floor: res.LogFloor, Rate: 10000})
		_, kept := e.Offer(collect.Record{Scope: "app", Severity: c.Severity, Template: fmt.Sprint(i), Span: spanFrom(c.Span)})
		if kept != (c.Want == "export") {
			t.Errorf("case %d %+v: exported %v", i, c, kept)
		}
		if got := collect.Select(res.Logs, res.LogFloor, c.Severity, spanFrom(c.Span)); got != (c.Want == "export") {
			t.Errorf("case %d %+v: Select %v", i, c, got)
		}
	}
}

func TestCollectorRateCapCases(t *testing.T) {
	type tc struct {
		Name    string `json:"name"`
		LogRate int    `json:"log_rate"`
		Groups  []struct {
			At       int64 `json:"at_ms"`
			Count    int   `json:"count"`
			Every    int64 `json:"every_ms"`
			Severity int   `json:"severity"`
		} `json:"groups"`
		Want struct {
			Kept      int   `json:"kept"`
			RateCap   int64 `json:"rate_cap"`
			KeptError *int  `json:"kept_error"`
		} `json:"want"`
	}
	if got := colField[int](t, "rate_cap", "units_per_token"); got != collect.UnitsPerToken {
		t.Errorf("units_per_token: contract %d, Go %d", got, collect.UnitsPerToken)
	}
	if got := colField[int](t, "rate_cap", "reserve_divisor"); got != collect.ReserveDivisor {
		t.Errorf("reserve_divisor: contract %d, Go %d", got, collect.ReserveDivisor)
	}
	for _, row := range colField[[]struct {
		LogRate int   `json:"log_rate"`
		Reserve int64 `json:"reserve"`
	}](t, "rate_cap", "reserve_cases") {
		if got := collect.ReserveTokens(row.LogRate); got != row.Reserve {
			t.Errorf("ReserveTokens(%d) = %d, want %d", row.LogRate, got, row.Reserve)
		}
	}
	type offer struct {
		t        int64
		g, i     int
		severity int
	}
	for _, c := range colCases[tc](t, "rate_cap") {
		t.Run(c.Name, func(t *testing.T) {
			// Every record in time order: at the same time in group order,
			// within a group in order.
			var offers []offer
			for gi, g := range c.Groups {
				sev := g.Severity
				if sev == 0 {
					sev = collect.SeverityError
				}
				for i := range g.Count {
					offers = append(offers, offer{g.At + int64(i)*g.Every, gi, i, sev})
				}
			}
			slices.SortStableFunc(offers, func(a, b offer) int { return cmp.Compare(a.t, b.t) })
			e, status, clock := testEngine(collect.EngineConfig{Rate: c.LogRate, Floor: collect.SeverityTrace})
			kept, keptError := 0, 0
			for _, o := range offers {
				clock.set(o.t)
				if _, ok := e.Offer(collect.Record{Scope: "app", Severity: o.severity, Template: fmt.Sprintf("t%d-%d", o.g, o.i)}); ok {
					kept++
					if o.severity >= collect.SeverityError {
						keptError++
					}
				}
			}
			if kept != c.Want.Kept || status.Snapshot().LogsDropped[collect.DropRateCap] != c.Want.RateCap {
				t.Errorf("kept %d rate_cap %d, want %+v", kept, status.Snapshot().LogsDropped[collect.DropRateCap], c.Want)
			}
			if c.Want.KeptError != nil && keptError != *c.Want.KeptError {
				t.Errorf("kept_error %d, want %d", keptError, *c.Want.KeptError)
			}
		})
	}
}

// volumeRecord is one [t_ms, logger, severity, template, message|null?, span?] row.
type volumeRecord struct {
	t                int64
	logger, template string
	severity         int
	message          string
	hasMessage       bool
	span             string // "trace:<label>", "unsampled:<label>" or empty
}

// labelTraceID is the contract's trace id for a span label: its UTF-8 bytes
// in hex, left-padded to 32 characters.
func labelTraceID(label string) string {
	h := hex.EncodeToString([]byte(label))
	return strings.Repeat("0", max(0, 32-len(h))) + h
}

// volumeFill is a case's fill: count distinct records inserted before
// records[before].
type volumeFill struct {
	Before int   `json:"before"`
	Count  int   `json:"count"`
	At     int64 `json:"at_ms"`
}

// volumeRecords is a case's records with its fill inserted.
func volumeRecords(recs []volumeRecord, f *volumeFill) []volumeRecord {
	if f == nil {
		return recs
	}
	fill := make([]volumeRecord, 0, f.Count)
	for i := range f.Count {
		fill = append(fill, volumeRecord{t: f.At, logger: "app", severity: 17, template: fmt.Sprintf("fill-%d", i)})
	}
	return slices.Concat(recs[:f.Before], fill, recs[f.Before:])
}

// volumeEngine is an engine in the case's mode (default all) with log_level
// TRACE.
func volumeEngine(logs string, rate int) (*collect.Engine, *collect.Status, *msClock) {
	if logs == "" {
		logs = collect.LogsAll
	}
	return testEngine(collect.EngineConfig{Rate: rate, Mode: logs, Floor: 1})
}

func (v *volumeRecord) UnmarshalJSON(b []byte) error {
	var row []any
	if err := json.Unmarshal(b, &row); err != nil {
		return err
	}
	if len(row) < 4 {
		return errors.New("a record has fewer than 4 fields")
	}
	v.t, v.logger, v.severity, v.template = int64(row[0].(float64)), row[1].(string), int(row[2].(float64)), row[3].(string)
	if len(row) > 4 && row[4] != nil {
		v.message, v.hasMessage = row[4].(string), true
	}
	if len(row) > 5 {
		v.span = row[5].(string)
	}
	return nil
}

func (v volumeRecord) record() collect.Record {
	body := v.template
	if v.hasMessage {
		body = v.message
	}
	r := collect.Record{Scope: v.logger, Severity: v.severity, Template: v.template, Body: body, HasBody: true}
	if kind, label, ok := strings.Cut(v.span, ":"); ok {
		// As apm's pipe sets it: the trace id only when the span is sampled.
		r.Span = collect.SpanUnsampled
		if kind == "trace" {
			r.Span, r.TraceID = collect.SpanSampled, labelTraceID(label)
		}
	}
	return r
}

func TestCollectorDedupCases(t *testing.T) {
	type tc struct {
		Name     string         `json:"name"`
		LogRate  int            `json:"log_rate"`
		Logs     string         `json:"logs"`
		Records  []volumeRecord `json:"records"`
		Fill     *volumeFill    `json:"fill"`
		Generate *struct {
			Distinct int   `json:"distinct_keys"`
			Every    int64 `json:"every_ms"`
			Repeat   int   `json:"then_repeat_key"`
		} `json:"generate"`
		Want struct {
			Kept      int   `json:"kept"`
			Duplicate int64 `json:"duplicate"`
			RateCap   int64 `json:"rate_cap"`
		} `json:"want"`
	}
	if got := colField[int64](t, "dedup", "window_ms"); got != collect.DedupWindowMS {
		t.Errorf("window_ms: contract %d, Go %d", got, collect.DedupWindowMS)
	}
	if got := colField[int](t, "dedup", "max_keys"); got != collect.DedupMaxKeys {
		t.Errorf("max_keys: contract %d, Go %d", got, collect.DedupMaxKeys)
	}
	for _, c := range colCases[tc](t, "dedup") {
		t.Run(c.Name, func(t *testing.T) {
			recs := volumeRecords(c.Records, c.Fill)
			if g := c.Generate; g != nil {
				for i := range g.Distinct {
					recs = append(recs, volumeRecord{t: int64(i) * g.Every, logger: "app", severity: 17, template: fmt.Sprintf("k%d", i)})
				}
				recs = append(recs, volumeRecord{t: int64(g.Distinct) * g.Every, logger: "app", severity: 17, template: fmt.Sprintf("k%d", g.Repeat)})
			}
			e, status, clock := volumeEngine(c.Logs, c.LogRate)
			kept := 0
			for _, r := range recs {
				clock.set(r.t)
				if _, ok := e.Offer(r.record()); ok {
					kept++
				}
			}
			d := status.Snapshot().LogsDropped
			if kept != c.Want.Kept || d[collect.DropDuplicate] != c.Want.Duplicate || d[collect.DropRateCap] != c.Want.RateCap {
				t.Errorf("kept %d duplicate %d rate_cap %d, want %+v", kept, d[collect.DropDuplicate], d[collect.DropRateCap], c.Want)
			}
		})
	}
}

func TestCollectorDropSummaryCases(t *testing.T) {
	type summary struct {
		At        int64 `json:"at_ms"`
		Total     int64 `json:"total"`
		RateCap   int64 `json:"rate_cap"`
		Duplicate int64 `json:"duplicate"`
		QueueFull int64 `json:"queue_full"`
		Paused    int64 `json:"paused"`
	}
	type tc struct {
		Name    string         `json:"name"`
		LogRate int            `json:"log_rate"`
		Logs    string         `json:"logs"`
		Records []volumeRecord `json:"records"`
		Fill    *volumeFill    `json:"fill"`
		Ticks   []int64        `json:"ticks"`
		Want    []summary      `json:"want"`
	}
	type reason struct {
		Key  string `json:"key"`
		Text string `json:"text"`
	}
	sec := colSection(t, "drop_summary")
	var interval int64
	var scope, format, severityText, separator string
	var severity int
	var attrs []string
	var reasons []reason
	_ = json.Unmarshal(sec["interval_ms"], &interval)
	_ = json.Unmarshal(sec["scope_name"], &scope)
	_ = json.Unmarshal(sec["body_format"], &format)
	_ = json.Unmarshal(sec["severity"], &severity)
	_ = json.Unmarshal(sec["severity_text"], &severityText)
	_ = json.Unmarshal(sec["attributes"], &attrs)
	_ = json.Unmarshal(sec["reasons_separator"], &separator)
	_ = json.Unmarshal(sec["reasons"], &reasons)
	if len(reasons) != len(collect.SummaryReasons) {
		t.Fatalf("summary reasons: contract %d, Go %d", len(reasons), len(collect.SummaryReasons))
	}
	for i, r := range reasons {
		want := strings.NewReplacer("{n}", "7", "{log_rate}", "100").Replace(r.Text)
		if g := collect.SummaryReasons[i]; g.Key != r.Key || fmt.Sprintf(g.Text, 7, 100) != want {
			t.Errorf("summary reason %d: Go %q %q, contract %q %q", i, g.Key, fmt.Sprintf(g.Text, 7, 100), r.Key, want)
		}
	}
	if interval != collect.SummaryInterval.Milliseconds() || scope != collect.SummaryScope || severity != collect.SeverityWarn {
		t.Errorf("summary interval %d scope %s severity %d differ from Go's", interval, scope, severity)
	}
	if !slices.Equal(attrs, collect.SDKOwnedAttributes) {
		t.Errorf("summary attributes: contract %v, Go %v", attrs, collect.SDKOwnedAttributes)
	}
	body := func(s summary, rate int) string {
		n := map[string]int64{"rate_cap": s.RateCap, "duplicate": s.Duplicate, "queue_full": s.QueueFull, "paused": s.Paused}
		var parts []string
		for _, r := range reasons {
			if n[r.Key] > 0 {
				parts = append(parts, strings.NewReplacer("{n}", fmt.Sprint(n[r.Key]), "{log_rate}", fmt.Sprint(rate)).Replace(r.Text))
			}
		}
		return strings.NewReplacer("{total}", fmt.Sprint(s.Total), "{reasons}", strings.Join(parts, separator)).Replace(format)
	}
	for _, c := range colCases[tc](t, "drop_summary") {
		t.Run(c.Name, func(t *testing.T) {
			e, _, clock := volumeEngine(c.Logs, c.LogRate)
			for _, r := range volumeRecords(c.Records, c.Fill) {
				clock.set(r.t)
				e.Offer(r.record())
			}
			var got []summary
			for _, tick := range c.Ticks {
				clock.set(tick)
				out, ok := e.Summary()
				if !ok {
					continue
				}
				s := summary{At: tick}
				for _, a := range out.Attrs {
					switch a.Key {
					case attrs[0]:
						s.RateCap = a.Int
					case attrs[1]:
						s.Duplicate = a.Int
					case attrs[2]:
						s.QueueFull = a.Int
					case attrs[3]:
						s.Paused = a.Int
					}
				}
				s.Total = s.RateCap + s.Duplicate + s.QueueFull + s.Paused
				if out.Body == nil || *out.Body != body(s, c.LogRate) {
					t.Errorf("summary body %v, want %q", out.Body, body(s, c.LogRate))
				}
				if out.Scope != scope || out.Severity != severity || out.SeverityText != severityText {
					t.Errorf("summary %s %d %s", out.Scope, out.Severity, out.SeverityText)
				}
				got = append(got, s)
			}
			if len(got) != len(c.Want) {
				t.Fatalf("summaries %+v, want %+v", got, c.Want)
			}
			for i := range got {
				if got[i] != c.Want[i] {
					t.Errorf("summary %d: %+v, want %+v", i, got[i], c.Want[i])
				}
			}
		})
	}
}

func TestCollectorSelfLoopGuardCases(t *testing.T) {
	type tc struct {
		Logger   string `json:"logger"`
		Message  string `json:"message"`
		InExport bool   `json:"in_export"`
		Want     string `json:"want"`
	}
	type rule struct {
		Loggers  []string `json:"drop_logger_prefixes"`
		Messages []string `json:"drop_message_prefixes"`
		Export   bool     `json:"export_context"`
	}
	r := colField[map[string]rule](t, "self_loop_guard", "rules")["go"]
	if len(r.Loggers) != 0 || r.Export || !slices.Equal(r.Messages, collect.GoSelfMessagePrefixes) {
		t.Errorf("Go self-loop rule: contract %+v, Go message prefixes %v", r, collect.GoSelfMessagePrefixes)
	}
	for _, c := range colCases[tc](t, "self_loop_guard") {
		e, status, _ := testEngine(collect.EngineConfig{Mode: collect.LogsErrors, Rate: 100})
		_, kept := e.Offer(collect.Record{Scope: c.Logger, Severity: collect.SeverityError, Template: c.Message, Body: c.Message, HasBody: true})
		self := status.Snapshot().LogsDropped[collect.DropSelf]
		switch c.Want {
		case "self":
			if kept || self != 1 || len(e.SummaryCounts()) != 0 {
				t.Errorf("%q: kept %v self %d summary %v", c.Message, kept, self, e.SummaryCounts())
			}
		case "selected":
			if !kept || self != 0 {
				t.Errorf("%q: kept %v self %d", c.Message, kept, self)
			}
		}
	}
}

// --- content ------------------------------------------------------------------

// textSpec is a string, or {repeat, times, suffix}.
func textSpec(t *testing.T, raw json.RawMessage) (string, bool) {
	t.Helper()
	if string(raw) == "null" {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, true
	}
	var r struct {
		Repeat string `json:"repeat"`
		Times  int    `json:"times"`
		Suffix string `json:"suffix"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("text spec %s: %v", raw, err)
	}
	return strings.Repeat(r.Repeat, r.Times) + r.Suffix, true
}

// maskSpec is a case's mask: "drop:<key>", "upper:<key>" or "raise:<key>".
func maskSpec(spec string) collect.MaskFunc {
	if spec == "" {
		return nil
	}
	op, key, _ := strings.Cut(spec, ":")
	return func(v any, k string) (any, error) {
		if k != key {
			return v, nil
		}
		switch op {
		case "drop":
			return nil, nil
		case "upper":
			return strings.ToUpper(fmt.Sprint(v)), nil
		}
		return nil, errors.New("mask raised")
	}
}

func TestCollectorContentCases(t *testing.T) {
	type tc struct {
		Name           string          `json:"name"`
		MaxChars       int             `json:"log_body_max_chars"`
		CaptureContent *bool           `json:"capture_content"`
		Mask           string          `json:"mask"`
		Attributes     bool            `json:"log_attributes"`
		Body           json.RawMessage `json:"body"`
		Exception      *struct {
			Type    string `json:"type"`
			Message string `json:"message"`
			Cause   *struct {
				Message string `json:"message"`
			} `json:"cause"`
		} `json:"exception"`
		FrameLines map[string]string          `json:"frame_lines"`
		Extras     map[string]json.RawMessage `json:"extras"`
		Want       map[string]json.RawMessage `json:"want"`
	}
	if got := colField[string](t, "content", "mark"); got != collect.Mark {
		t.Errorf("mark: contract %q, Go %q", got, collect.Mark)
	}
	limits := colField[struct {
		Keys      int `json:"max_keys"`
		KeyChars  int `json:"max_key_chars"`
		ValueChar int `json:"max_value_chars"`
	}](t, "content", "extras_limits")
	if limits.Keys != collect.MaxExtraKeys || limits.KeyChars != collect.MaxExtraKeyChars || limits.ValueChar != collect.MaxExtraValueChars {
		t.Errorf("extras limits: contract %+v differ from Go's", limits)
	}
	for _, c := range colCases[tc](t, "content") {
		t.Run(c.Name, func(t *testing.T) {
			capture := c.CaptureContent == nil || *c.CaptureContent
			e, status, _ := testEngine(collect.EngineConfig{
				Mode: collect.LogsErrors, Rate: 100, BodyMaxChars: c.MaxChars, Attributes: c.Attributes,
				CaptureContent: capture, Mask: maskSpec(c.Mask),
			})
			rec := collect.Record{Scope: "app", Severity: collect.SeverityError, Template: c.Name}
			if c.Body != nil {
				rec.Body, rec.HasBody = textSpec(t, c.Body)
			}
			const stack = "goroutine 1 [running]:\nmain.charge(...)\n\t/srv/app/billing.go:17 +0x1d\n"
			if c.Exception != nil {
				// Go's generic error; a cause is wrapped (%w), so its text
				// is in the error's own.
				err := errors.New(strings.ReplaceAll(c.Exception.Message, "{frame_line}", c.FrameLines["go"]))
				if c.Exception.Cause != nil {
					err = fmt.Errorf("%w: %w", err, errors.New(c.Exception.Cause.Message))
				}
				rec.Exception = &collect.Exception{Type: c.Exception.Type, Message: err.Error(), Stacktrace: stack}
			}
			for k, raw := range c.Extras {
				if k == "generate" {
					var g struct {
						Count  int    `json:"count"`
						Prefix string `json:"key_prefix"`
						Pad    int    `json:"pad"`
					}
					_ = json.Unmarshal(raw, &g)
					for i := range g.Count {
						rec.Extras = append(rec.Extras, collect.Extra{Key: fmt.Sprintf("%s%0*d", g.Prefix, g.Pad, i), Value: i})
					}
					continue
				}
				var long struct {
					KeyRepeat string `json:"key_repeat"`
					KeyTimes  int    `json:"key_times"`
					Value     string `json:"value"`
				}
				if json.Unmarshal(raw, &long) == nil && long.KeyTimes > 0 {
					rec.Extras = append(rec.Extras, collect.Extra{Key: strings.Repeat(long.KeyRepeat, long.KeyTimes), Value: long.Value})
					continue
				}
				v, _ := textSpec(t, raw)
				rec.Extras = append(rec.Extras, collect.Extra{Key: k, Value: v})
			}
			out, ok := e.Offer(rec)
			if !ok {
				t.Fatal("the record was not kept")
			}
			attrs := map[string]string{}
			var extraKeys []string
			for _, a := range out.Attrs {
				attrs[a.Key] = a.Str
				if !slices.Contains(collect.AllowedAttributes, a.Key) {
					extraKeys = append(extraKeys, a.Key)
				}
			}
			for k, raw := range c.Want {
				switch k {
				case "body":
					want, has := textSpec(t, raw)
					if (out.Body != nil) != has || (has && *out.Body != want) {
						t.Errorf("body %v (len %d), want %v %d", out.Body != nil, bodyLen(out.Body), has, utf8.RuneCountInString(want))
					}
				case "exception.message", "exception.type":
					want, has := textSpec(t, raw)
					got, ok := attrs[k]
					if ok != has || got != want {
						t.Errorf("%s: %q %v, want %q %v", k, got, ok, want, has)
					}
				case "stacktrace_kept":
					if _, ok := attrs[collect.KeyExceptionStacktrace]; !ok {
						t.Error("the stack trace was dropped")
					}
				case "mask_errors":
					var n int64
					_ = json.Unmarshal(raw, &n)
					if got := status.Snapshot().MaskErrors; got != n {
						t.Errorf("mask_errors %d, want %d", got, n)
					}
				case "extra_keys":
					var w struct {
						First string `json:"first"`
						Last  string `json:"last"`
						Count int    `json:"count"`
					}
					_ = json.Unmarshal(raw, &w)
					sort.Strings(extraKeys)
					if len(extraKeys) != w.Count || extraKeys[0] != w.First || extraKeys[len(extraKeys)-1] != w.Last {
						t.Errorf("extra keys %v, want %+v", extraKeys, w)
					}
				case "present_attributes":
					var w map[string]json.RawMessage
					_ = json.Unmarshal(raw, &w)
					for ak, av := range w {
						want, _ := textSpec(t, av)
						if attrs[ak] != want {
							t.Errorf("attribute %s: %q, want %q", ak, attrs[ak], want)
						}
					}
				case "dropped_key_chars":
					var n int
					_ = json.Unmarshal(raw, &n)
					for ak := range attrs {
						if utf8.RuneCountInString(ak) == n {
							t.Errorf("a key of %d chars was sent", n)
						}
					}
				case "no_extras":
					if len(extraKeys) > 0 {
						t.Errorf("extras sent: %v", extraKeys)
					}
				case "stack_has_frame":
					if !goStackHasFrame(attrs[collect.KeyExceptionStacktrace]) {
						t.Errorf("no frame the server reads in %q", attrs[collect.KeyExceptionStacktrace])
					}
				case "stack_unchanged":
					if got := attrs[collect.KeyExceptionStacktrace]; got != stack {
						t.Errorf("stack %q, want %q", got, stack)
					}
				case "absent_text":
					var text string
					_ = json.Unmarshal(raw, &text)
					if out.Body != nil && strings.Contains(*out.Body, text) {
						t.Errorf("body carries %q", text)
					}
					for ak, av := range attrs {
						if strings.Contains(ak, text) || strings.Contains(av, text) {
							t.Errorf("attribute %s=%q carries %q", ak, av, text)
						}
					}
				default:
					t.Fatalf("unknown want key %s", k)
				}
			}
		})
	}
}

// goStackHasFrame reports whether obslog's Go rule reads a frame: a
// function line followed by its file line.
func goStackHasFrame(stack string) bool {
	lines := strings.Split(stack, "\n")
	for i := 1; i < len(lines); i++ {
		if goFileLine.MatchString(lines[i]) && lines[i-1] != "" && !strings.HasPrefix(lines[i-1], "\t") {
			return true
		}
	}
	return false
}

var goFileLine = regexp.MustCompile(`^\t(.+\.go):(\d+)(?: \+0x[0-9a-f]+)?\s*$`)

func bodyLen(b *string) int {
	if b == nil {
		return -1
	}
	return utf8.RuneCountInString(*b)
}

func TestCollectorStacktraceCapCases(t *testing.T) {
	sec := colSection(t, "stacktrace_cap")
	var maxLines, maxChars int
	var head, tail string
	var first []string
	_ = json.Unmarshal(sec["max_lines"], &maxLines)
	_ = json.Unmarshal(sec["max_chars"], &maxChars)
	_ = json.Unmarshal(sec["marker_head"], &head)
	_ = json.Unmarshal(sec["marker_tail"], &tail)
	_ = json.Unmarshal(sec["innermost_first"], &first)
	if maxLines != collect.StackMaxLines || maxChars != collect.StackMaxChars {
		t.Errorf("stack caps: contract %d lines %d chars differ from Go's", maxLines, maxChars)
	}
	if !slices.Contains(first, "go") {
		t.Fatal("the contract no longer lists Go as innermost-first")
	}
	// The rule for an innermost-first runtime, as the section words it.
	want := func(s string) string {
		lines := strings.Split(s, "\n")
		if len(lines) <= maxLines && utf8.RuneCountInString(s) <= maxChars {
			return s
		}
		if len(lines) > maxLines {
			lines = lines[:maxLines]
		}
		out := []rune(strings.Join(lines, "\n"))
		if len(out) > maxChars {
			out = out[:maxChars]
		}
		return string(out) + tail
	}
	frame := func(i int, pad int) string {
		return fmt.Sprintf("main.f%d(%s)\n\t/srv/app/f.go:%d +0x1d", i, strings.Repeat("x", pad), i+1)
	}
	stack := func(frames, pad int, trailing bool) string {
		parts := []string{"goroutine 1 [running]:"}
		for i := range frames {
			parts = append(parts, frame(i, pad))
		}
		s := strings.Join(parts, "\n")
		if trailing {
			s += "\n"
		}
		return s
	}
	for _, s := range []string{
		stack(10, 0, true),
		stack(149, 0, true),
		stack(150, 0, false),
		stack(150, 0, true),
		stack(400, 0, true),
		stack(100, 300, true),
		stack(20, 2000, false),
		strings.Repeat("é", maxChars+10),
	} {
		got := collect.CapStack(s, false)
		if got != want(s) {
			t.Errorf("stack of %d lines, %d chars: cut to %d lines, %d chars; want %d, %d",
				strings.Count(s, "\n")+1, utf8.RuneCountInString(s), strings.Count(got, "\n")+1, utf8.RuneCountInString(got),
				strings.Count(want(s), "\n")+1, utf8.RuneCountInString(want(s)))
		}
		if strings.HasPrefix(s, "goroutine") && !strings.HasPrefix(got, "goroutine 1 [running]:\nmain.f0(") {
			t.Error("the cut lost the innermost frame")
		}
	}
}

// --- the collectors' states (Init) ------------------------------------------------

// fakeAddon is an add-on that records what the core asks it to start.
type fakeAddon struct {
	mu   sync.Mutex
	cfgs []collect.Config
}

func (f *fakeAddon) Start(_ context.Context, cfg collect.Config) (collect.Running, error) {
	f.mu.Lock()
	f.cfgs = append(f.cfgs, cfg)
	f.mu.Unlock()
	return fakeRunning{}, nil
}

func (f *fakeAddon) last() (collect.Config, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cfgs) == 0 {
		return collect.Config{}, false
	}
	return f.cfgs[len(f.cfgs)-1], true
}

type fakeRunning struct{}

func (fakeRunning) Flush(context.Context) error    { return nil }
func (fakeRunning) Shutdown(context.Context) error { return nil }

// withAddon registers a (fake) add-on for one test; nil means none.
func withAddon(t *testing.T, a collect.Addon) {
	t.Helper()
	prev := collect.Registered()
	collect.Register(a)
	t.Cleanup(func() { collect.Register(prev) })
}

// collectorNotes and collectorWarnings are the collectors' own lines.
func collectorLines() (notes, warnings []string) {
	s := collectorStatus().Snapshot()
	return s.Notes, s.Warnings
}

func TestCollectorServerlessCases(t *testing.T) {
	type tc struct {
		Name string            `json:"name"`
		Args map[string]any    `json:"args"`
		Env  map[string]string `json:"env"`
		Want struct {
			Logs    string `json:"logs_state"`
			Metrics string `json:"metrics_state"`
			Notes   *int   `json:"notes"`
		} `json:"want"`
	}
	markers := colField[[]string](t, "serverless", "env_markers")
	if !slices.Equal(markers, serverlessMarkers) {
		t.Errorf("serverless markers: contract %v, Go %v", markers, serverlessMarkers)
	}
	for _, c := range colCases[tc](t, "serverless") {
		t.Run(c.Name, func(t *testing.T) {
			setup(t)
			withAddon(t, &fakeAddon{})
			gw := newStub(t)
			for k, v := range c.Env {
				t.Setenv(k, v)
			}
			o := collectorOptions(t, c.Args)
			o.Destination, o.OrgURL, o.APIKey = DestinationOnline, gw.URL, "ik_1.s"
			memInit(t, o)
			waitCollectors()
			d := GetDiagnostics()
			if c.Want.Logs != "" && d.Collectors["logs"] != c.Want.Logs {
				t.Errorf("logs %s, want %s", d.Collectors["logs"], c.Want.Logs)
			}
			if c.Want.Metrics != "" && d.Collectors["metrics"] != c.Want.Metrics {
				t.Errorf("metrics %s, want %s", d.Collectors["metrics"], c.Want.Metrics)
			}
			if c.Want.Notes != nil {
				if notes, _ := collectorLines(); len(notes) != *c.Want.Notes {
					t.Errorf("notes %q, want %d", notes, *c.Want.Notes)
				}
			}
		})
	}
}

func TestCollectorDestinationCases(t *testing.T) {
	type tc struct {
		Name        string          `json:"name"`
		Destination string          `json:"destination"`
		Gateway     string          `json:"gateway"`
		Credential  bool            `json:"credential"`
		Whoami      json.RawMessage `json:"whoami"`
		Logs        string          `json:"logs"`
		Metrics     string          `json:"metrics"`
		Want        struct {
			Logs            string `json:"logs_state"`
			Metrics         string `json:"metrics_state"`
			LogsURL         string `json:"logs_url"`
			MetricsURL      string `json:"metrics_url"`
			Notes           *int   `json:"notes"`
			Warnings        *int   `json:"warnings"`
			LocalLogExports *int   `json:"local_log_exports"`
		} `json:"want"`
	}
	fields := colField[struct {
		App []string `json:"app"`
		Org string   `json:"org_signals"`
	}](t, "destination", "whoami_fields")
	if !slices.Equal(fields.App, []string{"can_send_logs", "can_send_metrics"}) || fields.Org != "org_signals" {
		t.Errorf("whoami fields: contract %+v differ from what checkWhoami reads", fields)
	}
	for _, c := range colCases[tc](t, "destination") {
		t.Run(c.Name, func(t *testing.T) {
			setup(t)
			addon := &fakeAddon{}
			withAddon(t, addon)
			gw := newStub(t)
			switch {
			case string(c.Whoami) == `"error"`:
				gw.route("GET", whoamiPath, func(stubReq) (int, any, map[string]string) {
					return 500, map[string]any{"error": "internal"}, nil
				})
			case len(c.Whoami) > 0 && string(c.Whoami) != "null":
				var body any
				_ = json.Unmarshal(c.Whoami, &body)
				gw.routeBody("GET", whoamiPath, body)
			}
			o := Options{Destination: c.Destination, OrgURL: gw.URL, Logs: c.Logs, Metrics: c.Metrics}
			if c.Credential {
				o.APIKey = "ik_1.s"
			}
			if c.Destination != DestinationOnline {
				o.NodeURL = deadURL(t)
			}
			memInit(t, o)
			waitCollectors()
			d := GetDiagnostics()
			if d.Collectors["logs"] != c.Want.Logs || (c.Want.Metrics != "" && d.Collectors["metrics"] != c.Want.Metrics) {
				t.Errorf("states %v, want logs %s metrics %s", d.Collectors, c.Want.Logs, c.Want.Metrics)
			}
			url := func(u string) string { return strings.Replace(u, c.Gateway, gw.URL, 1) }
			cfg, started := addon.last()
			if c.Want.LogsURL != "" && (!started || cfg.LogsURL != url(c.Want.LogsURL)) {
				t.Errorf("logs url %q, want %q", cfg.LogsURL, url(c.Want.LogsURL))
			}
			if c.Want.MetricsURL != "" && (!started || cfg.MetricsURL != url(c.Want.MetricsURL)) {
				t.Errorf("metrics url %q, want %q", cfg.MetricsURL, url(c.Want.MetricsURL))
			}
			if started && cfg.Headers["Authorization"] != "Bearer ik_1.s" {
				t.Errorf("the collectors' credential header %q", cfg.Headers["Authorization"])
			}
			if c.Want.LocalLogExports != nil && started && !strings.HasPrefix(cfg.LogsURL, gw.URL) {
				t.Errorf("logs go to %q, not the gateway", cfg.LogsURL)
			}
			notes, warnings := collectorLines()
			if c.Want.Notes != nil && len(notes) != *c.Want.Notes {
				t.Errorf("notes %q, want %d", notes, *c.Want.Notes)
			}
			if c.Want.Warnings != nil && len(warnings) != *c.Want.Warnings {
				t.Errorf("warnings %q, want %d", warnings, *c.Want.Warnings)
			}
			if started {
				who := gw.seen(whoamiPath)
				if len(who) != 1 || who[0].Headers.Get("Authorization") != "Bearer ik_1.s" {
					t.Errorf("whoami asked %d times", len(who))
				}
			}
		})
	}
}

func TestCollectorAddonCases(t *testing.T) {
	type tc struct {
		Name      string         `json:"name"`
		Args      map[string]any `json:"args"`
		Installed bool           `json:"addon_installed"`
		Want      struct {
			Logs    string `json:"logs_state"`
			Metrics string `json:"metrics_state"`
			Notes   *int   `json:"notes_containing_install"`
			Raised  bool   `json:"raised"`
		} `json:"want"`
	}
	type row struct {
		Package   string   `json:"package"`
		Install   string   `json:"install"`
		NeededFor []string `json:"needed_for"`
	}
	r := colField[map[string]row](t, "addon", "rows")["go"]
	if r.Package != collect.AddonModule || r.Install != collect.AddonInstall {
		t.Errorf("Go add-on row %+v differs from %s / %s", r, collect.AddonModule, collect.AddonInstall)
	}
	if !slices.Equal(r.NeededFor, []string{"logs", "metrics"}) {
		t.Errorf("Go add-on needed_for %v: the core starts both only through the add-on", r.NeededFor)
	}
	for _, c := range colCases[tc](t, "addon") {
		t.Run(c.Name, func(t *testing.T) {
			setup(t)
			if c.Installed {
				withAddon(t, &fakeAddon{})
			} else {
				withAddon(t, nil)
			}
			gw := newStub(t)
			o := collectorOptions(t, c.Args)
			o.Destination, o.OrgURL, o.APIKey, o.Exporter = DestinationOnline, gw.URL, "ik_1.s", nil
			if _, err := Init(context.Background(), o); (err != nil) != c.Want.Raised {
				t.Fatalf("Init error %v, want raised %v", err, c.Want.Raised)
			}
			waitCollectors()
			d := GetDiagnostics()
			if c.Want.Logs != "" && d.Collectors["logs"] != c.Want.Logs {
				t.Errorf("logs %s, want %s", d.Collectors["logs"], c.Want.Logs)
			}
			if c.Want.Metrics != "" && d.Collectors["metrics"] != c.Want.Metrics {
				t.Errorf("metrics %s, want %s", d.Collectors["metrics"], c.Want.Metrics)
			}
			if c.Want.Notes != nil {
				n := 0
				for _, note := range d.Notes {
					if strings.Contains(note, r.Install) {
						n++
					}
				}
				if n != *c.Want.Notes {
					t.Errorf("%d notes contain %q, want %d: %q", n, r.Install, *c.Want.Notes, d.Notes)
				}
			}
		})
	}
}

func TestCollectorDiagnostics(t *testing.T) {
	sec := colSection(t, "diagnostics")
	var keys, dropped, states []string
	_ = json.Unmarshal(sec["keys"], &keys)
	_ = json.Unmarshal(sec["logs_dropped_keys"], &dropped)
	_ = json.Unmarshal(sec["states"], &states)
	if !slices.Equal(dropped, collect.DropReasons) {
		t.Errorf("drop reasons: contract %v, Go %v", dropped, collect.DropReasons)
	}
	goStates := []string{
		collect.StateOff, collect.StateOn, collect.StateAddonMissing, collect.StateUnavailable,
		collect.StateNotOnline, collect.StateSignalRefused, collect.StatePaused, collect.StateServerlessOff,
	}
	if !slices.Equal(states, goStates) {
		t.Errorf("states: contract %v, Go %v", states, goStates)
	}
	check := func(t *testing.T) {
		raw, err := json.Marshal(GetDiagnostics())
		if err != nil {
			t.Fatal(err)
		}
		var d map[string]any
		_ = json.Unmarshal(raw, &d)
		for _, k := range keys {
			if _, ok := d[k]; !ok {
				t.Errorf("diagnostics has no %s", k)
			}
		}
		ld, _ := d["logs_dropped"].(map[string]any)
		for _, k := range dropped {
			if v, ok := ld[k]; !ok || v != float64(0) {
				t.Errorf("logs_dropped.%s = %v, want 0", k, v)
			}
		}
		cs, _ := d["collectors"].(map[string]any)
		for _, k := range []string{"logs", "exceptions", "metrics"} {
			if !slices.Contains(states, fmt.Sprint(cs[k])) {
				t.Errorf("collectors.%s = %v, not a state", k, cs[k])
			}
		}
		for _, k := range []string{"logs_exported", "logs_failed_exports", "metrics_exports", "metrics_failed_exports", "mask_errors"} {
			if d[k] != float64(0) {
				t.Errorf("%s = %v, want 0", k, d[k])
			}
		}
	}
	t.Run("before Init", func(t *testing.T) {
		setup(t)
		check(t)
	})
	t.Run("logs and metrics on", func(t *testing.T) {
		setup(t)
		withAddon(t, &fakeAddon{})
		gw := newStub(t)
		memInit(t, Options{Destination: DestinationOnline, OrgURL: gw.URL, APIKey: "ik_1.s", Logs: "errors", Metrics: "runtime"})
		waitCollectors()
		check(t)
		d := GetDiagnostics()
		if d.Collectors["logs"] != collect.StateOn || d.Collectors["exceptions"] != collect.StateOn || d.Collectors["metrics"] != collect.StateOn {
			t.Errorf("collectors %v", d.Collectors)
		}
		if d.Logs != "errors" || d.LogsSource != collect.SourceArgument || d.LogFloor != collect.SeverityError || d.Metrics != "runtime" {
			t.Errorf("diagnostics %s %s %d %s", d.Logs, d.LogsSource, d.LogFloor, d.Metrics)
		}
	})
}

// TestCollectorsReinitKeepsAddon: a second Init with the same options keeps
// the running collectors; a changed option restarts them.
func TestCollectorsReinitKeepsAddon(t *testing.T) {
	setup(t)
	addon := &fakeAddon{}
	withAddon(t, addon)
	gw := newStub(t)
	o := Options{Destination: DestinationOnline, OrgURL: gw.URL, APIKey: "ik_1.s", Logs: "errors", Exporter: nil}
	for range 2 {
		memInit(t, o)
	}
	if n := len(addon.cfgs); n != 1 {
		t.Errorf("the add-on started %d times for one configuration", n)
	}
	o.Logs = "all"
	memInit(t, o)
	if n := len(addon.cfgs); n != 2 {
		t.Errorf("a changed log mode did not restart the add-on (%d starts)", n)
	}
	Shutdown(context.Background())
	if d := GetDiagnostics(); d.Collectors["logs"] != collect.StateOn {
		t.Errorf("after Shutdown the last states stay readable, got %v", d.Collectors)
	}
}
