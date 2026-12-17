package superbased

// The log and runtime-metric collectors (contract
// sdk/contract/collector-cases.json, docs/sdk/logs-and-metrics.md): the core
// resolves the options and decides each collector's state; the apm add-on
// (module github.com/superbasedapp/observer/sdk/go/apm) runs the slog handler
// and the exporters. The core never requires the add-on: it starts the
// collectors only through the add-on's registration (internal/collect).

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/superbasedapp/observer/sdk/go/internal/collect"
	"go.opentelemetry.io/otel/attribute"
)

// The OTLP paths of the two collectors on the organization's gateway, and
// the whoami route the SDK asks once when one starts.
const (
	logsPath    = "/v1/logs"
	metricsPath = "/v1/metrics"
	whoamiPath  = "/v1/sdk/whoami"
)

// serverlessMarkers name a serverless runtime when one is set and not empty
// (contract serverless env_markers).
var serverlessMarkers = []string{"AWS_LAMBDA_FUNCTION_NAME", "FUNCTIONS_WORKER_RUNTIME", "FUNCTION_TARGET", "VERCEL"}

func isServerless(env envFunc) bool {
	for _, m := range serverlessMarkers {
		if strings.TrimSpace(env.get(m)) != "" {
			return true
		}
	}
	return false
}

// The collectors' notes and warnings.
const (
	noteServerless   = "metrics: SUPERBASED_METRICS=runtime is off in a serverless runtime, where a periodic reader is waste; set Metrics: \"runtime\" in code to keep it"
	noteAddonMissing = "%s need the apm add-on, which this program does not import: " + collect.AddonInstall + ", then import \"" + collect.AddonModule + "\" (apm.Handler for logs)"
	noteNotOnline    = "logs and metrics go only to the organization's gateway (destination online or both, with a gateway and an SDK credential); destination %s sends neither"
)

// collectorPlan is each collector's starting state and the notes saying why.
type collectorPlan struct {
	logs, metrics string
	notes         []string
}

// decideCollectors: off unless asked; metrics asked by environment in a
// serverless runtime are serverless_off; without the add-on, addon_missing;
// without a ready online leg, not_online; else on.
func decideCollectors(s Settings, p *plan, env envFunc, addon bool) collectorPlan {
	out := collectorPlan{logs: collect.StateOff, metrics: collect.StateOff}
	wantLogs := s.Logs != collect.LogsOff
	wantMetrics := s.Metrics != collect.MetricsOff
	if wantMetrics && s.MetricsSource == collect.SourceEnv && isServerless(env) {
		out.metrics, wantMetrics = collect.StateServerlessOff, false
		out.notes = append(out.notes, noteServerless)
	}
	if !wantLogs && !wantMetrics {
		return out
	}
	state := collect.StateOn
	switch {
	case !addon:
		state = collect.StateAddonMissing
		var what []string
		if wantLogs {
			what = append(what, "logs")
		}
		if wantMetrics {
			what = append(what, "runtime metrics")
		}
		out.notes = append(out.notes, fmt.Sprintf(noteAddonMissing, strings.Join(what, " and ")))
	case p == nil || !p.onlineEnabled():
		state = collect.StateNotOnline
		dest := DestinationLocal
		if p != nil {
			dest = p.destination
		}
		out.notes = append(out.notes, fmt.Sprintf(noteNotOnline, dest))
	}
	if wantLogs {
		out.logs = state
	}
	if wantMetrics {
		out.metrics = state
	}
	return out
}

// collectors is the last Init's collectors.
var collectors struct {
	mu      sync.Mutex
	status  *collect.Status
	running collect.Running
	key     string
	whoami  chan struct{} // closed once the whoami check finished
}

// resourceAttributes is the trace resource the SDK's own provider carries:
// OTEL_RESOURCE_ATTRIBUTES, the process-wide identity and service.name.
func resourceAttributes(s Settings) []attribute.KeyValue {
	attrs := []attribute.KeyValue{}
	keys := make([]string, 0, len(s.ResourceAttrs))
	for k := range s.ResourceAttrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		attrs = append(attrs, attribute.String(k, s.ResourceAttrs[k]))
	}
	attrs = append(attrs, s.identity()...)
	return append(attrs, attribute.String(keyServiceName, s.ServiceName))
}

func funcID(f any) uintptr {
	v := reflect.ValueOf(f)
	if !v.IsValid() || v.IsNil() {
		return 0
	}
	return v.Pointer()
}

// logOnceAt writes msg at level once per process (the collectors' notes and
// warnings, like the destination plan's).
func logOnceAt(level slog.Level, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	loggedMu.Lock()
	seen := logged[msg]
	logged[msg] = true
	loggedMu.Unlock()
	if !seen {
		logf(level, "%s", msg)
	}
}

func noteLogsPlanRefusal(what string, status int, body []byte, header http.Header) bool {
	r := ParsePlanRefusal(status, body, header)
	if r == nil {
		return false
	}
	notePlanRefusal(r, what)
	return true
}

// startCollectors starts (or keeps, when nothing changed) the collectors
// this Init asks for. It never fails Init.
func startCollectors(ctx context.Context, s Settings, p *plan, opts Options) {
	addon := collect.Registered()
	d := decideCollectors(s, p, osEnv, addon != nil)
	on := d.logs == collect.StateOn || d.metrics == collect.StateOn
	logsURL, metricsURL, key := "", "", ""
	if on {
		logsURL, metricsURL, key = p.gatewayURL+logsPath, p.gatewayURL+metricsPath, p.key
	}
	cfgKey := fmt.Sprintf("%s|%s|%+v|%s|%s|%s|%v|%t|%d|%x|%s|%s|%v",
		d.logs, d.metrics, collectorFields(s), logsURL, metricsURL, key, resourceAttributes(s),
		s.CaptureContent, s.MaxContentChars, funcID(opts.Mask), s.ExportTimeout, s.ShutdownTimeout, addon != nil)

	collectors.mu.Lock()
	defer collectors.mu.Unlock()
	if collectors.status != nil && collectors.key == cfgKey && (collectors.running != nil || !on) {
		return
	}
	stopCollectorsLocked(s.ShutdownTimeout)
	status := collect.NewStatus(d.logs, d.metrics, logOnceAt)
	for _, n := range d.notes {
		status.Note(n)
	}
	collectors.status, collectors.key = status, cfgKey
	if !on {
		return
	}
	var engine *collect.Engine
	if d.logs == collect.StateOn {
		engine = collect.NewEngine(collect.EngineConfig{
			Mode: s.Logs, Floor: s.LogFloor, Rate: s.LogRate, BodyMaxChars: s.LogBodyMaxChars,
			Attributes: s.LogAttributes, CaptureContent: s.CaptureContent, Mask: opts.Mask,
			SelfMessagePrefixes: collect.GoSelfMessagePrefixes,
		}, status)
	}
	cfg := collect.Config{
		Logs: d.logs == collect.StateOn, Metrics: d.metrics == collect.StateOn,
		LogsURL: logsURL, MetricsURL: metricsURL,
		Headers:  map[string]string{"Authorization": "Bearer " + key},
		Resource: resourceAttributes(s), ServiceName: s.ServiceName,
		ExportTimeout: s.ExportTimeout, ShutdownTimeout: s.ShutdownTimeout,
		MetricsInterval: s.MetricsInterval,
		Engine:          engine, Status: status, Logf: logf,
		NotePlanRefusal: noteLogsPlanRefusal,
	}
	running, err := startAddon(ctx, addon, cfg)
	if err != nil {
		for _, sig := range []string{collect.SignalLogs, collect.SignalMetrics} {
			if status.State(sig) == collect.StateOn {
				status.SetState(sig, collect.StateUnavailable)
			}
		}
		status.Warn("logs and metrics could not start: " + err.Error())
		return
	}
	collectors.running = running
	done := make(chan struct{})
	collectors.whoami = done
	gateway, timeout := p.gatewayURL, s.APITimeout
	go func() {
		defer close(done)
		checkWhoami(gateway, key, timeout, status)
	}()
}

// startAddon starts the add-on, a panic read as an error.
func startAddon(ctx context.Context, a collect.Addon, cfg collect.Config) (r collect.Running, err error) {
	defer func() {
		if v := recover(); v != nil {
			r, err = nil, fmt.Errorf("the apm add-on panicked: %v", v)
		}
	}()
	return a.Start(ctx, cfg)
}

// collectorFields are the collector settings, for the change check.
func collectorFields(s Settings) [9]any {
	return [9]any{s.Logs, s.LogFloor, s.LogRate, s.LogBodyMaxChars, s.LogAttributes, s.Metrics, s.MetricsInterval, s.ServiceName, s.APITimeout}
}

// checkWhoami asks the gateway once what this key may send: a key without
// the signal (app.can_send_logs / can_send_metrics false) or an
// organization that refuses it (org_signals false) turns that collector to
// signal_refused with one warning. No answer, a non-200 answer or a missing
// field changes nothing: the export decides.
func checkWhoami(gateway, key string, timeout time.Duration, status *collect.Status) {
	resp := doRequest(context.Background(), http.MethodGet, joinURL(gateway, whoamiPath, nil), nil,
		map[string]string{"Authorization": "Bearer " + key}, timeout)
	if resp.status != http.StatusOK || resp.obj() == nil {
		return
	}
	app, _ := resp.obj()["app"].(map[string]any)
	org, _ := resp.obj()["org_signals"].(map[string]any)
	refused := func(signal, field string) bool {
		if v, ok := app[field].(bool); ok && !v {
			return true
		}
		v, ok := org[signal].(bool)
		return ok && !v
	}
	if refused(collect.SignalLogs, "can_send_logs") {
		status.Refuse(collect.SignalLogs, collect.RefusedWarning(collect.SignalLogs))
	}
	if refused(collect.SignalMetrics, "can_send_metrics") {
		status.Refuse(collect.SignalMetrics, collect.RefusedWarning(collect.SignalMetrics))
	}
}

// stopCollectorsLocked shuts the running add-on down, bounded.
func stopCollectorsLocked(timeout time.Duration) bool {
	r := collectors.running
	collectors.running = nil
	if r == nil {
		return true
	}
	ok, _ := runBounded(timeout, r.Shutdown)
	return ok
}

// flushCollectors exports the queued log records, bounded.
func flushCollectors(timeout time.Duration) bool {
	collectors.mu.Lock()
	r := collectors.running
	collectors.mu.Unlock()
	if r == nil {
		return true
	}
	ok, err := runBounded(timeout, r.Flush)
	return ok && err == nil
}

// shutdownCollectors stops the collectors (the last drop summary, a flush).
func shutdownCollectors(timeout time.Duration) bool {
	collectors.mu.Lock()
	defer collectors.mu.Unlock()
	collectors.key = ""
	return stopCollectorsLocked(timeout)
}

// waitCollectors waits for the whoami check of the last Init (tests).
func waitCollectors() {
	collectors.mu.Lock()
	ch := collectors.whoami
	collectors.mu.Unlock()
	if ch != nil {
		<-ch
	}
}

func collectorStatus() *collect.Status {
	collectors.mu.Lock()
	defer collectors.mu.Unlock()
	return collectors.status
}

// collectorDiagnostics fills the collector keys of d.
func collectorDiagnostics(d *Diagnostics) {
	d.Logs, d.Metrics = collect.LogsOff, collect.MetricsOff
	d.LogsSource, d.MetricsSource = collect.SourceDefault, collect.SourceDefault
	if st := CurrentSettings(); st != nil {
		d.Logs, d.LogsSource, d.LogFloor = st.Logs, st.LogsSource, st.LogFloor
		d.Metrics, d.MetricsSource = st.Metrics, st.MetricsSource
	}
	snap := collectorStatus().Snapshot()
	d.Collectors = map[string]string{"logs": snap.Logs, "exceptions": snap.Logs, "metrics": snap.Metrics}
	d.LogsExported, d.LogsFailedExports = snap.LogsExported, snap.LogsFailedExports
	d.MetricsExports, d.MetricsFailedExports = snap.MetricsExports, snap.MetricsFailedExports
	d.LogsDropped = snap.LogsDropped
	d.MaskErrors += snap.MaskErrors
	d.Warnings = append(d.Warnings, snap.Warnings...)
	d.Notes = append(d.Notes, snap.Notes...)
}

// resetCollectors stops the collectors and forgets their status (tests).
func resetCollectors() {
	collectors.mu.Lock()
	defer collectors.mu.Unlock()
	stopCollectorsLocked(time.Second)
	collectors.status, collectors.key, collectors.whoami = nil, "", nil
}
