package apm

import (
	"context"
	"errors"
	goruntime "runtime"
	"time"

	"github.com/superbasedapp/observer/sdk/go/internal/collect"
	"go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
)

// meterName is the scope of the add-on's own runtime reader.
const meterName = "github.com/superbasedapp/observer/sdk/go/apm"

// The metrics the add-on exports (contract runtime_metrics emits go), by
// the scope that makes them. Everything else is dropped by a view.
var keptMetrics = map[string]map[string]bool{
	runtime.ScopeName: {
		"go.memory.used":     true,
		"go.memory.limit":    true,
		"go.goroutine.count": true,
	},
	meterName: {
		"process.cpu.time":                     true,
		"process.memory.usage":                 true,
		"process.runtime.go.gc.count":          true,
		"process.runtime.go.gc.pause_total_ns": true,
	},
}

// keepView keeps the curated metrics and drops every other one.
func keepView(i sdkmetric.Instrument) (sdkmetric.Stream, bool) {
	if keptMetrics[i.Scope.Name][i.Name] {
		return sdkmetric.Stream{Name: i.Name, Description: i.Description, Unit: i.Unit}, true
	}
	return sdkmetric.Stream{Name: i.Name, Description: i.Description, Unit: i.Unit, Aggregation: sdkmetric.AggregationDrop{}}, true
}

// metricsPipe is the running runtime-metric collector.
type metricsPipe struct {
	provider *sdkmetric.MeterProvider
}

// startMetrics starts the meter provider: one periodic reader exporting to
// the gateway's /v1/metrics, the contrib runtime instruments and the
// add-on's own reader.
func startMetrics(ctx context.Context, cfg collect.Config, res *resource.Resource) (*metricsPipe, error) {
	exp, err := otlpmetrichttp.New(ctx,
		otlpmetrichttp.WithEndpointURL(cfg.MetricsURL),
		otlpmetrichttp.WithHeaders(cfg.Headers),
		otlpmetrichttp.WithTimeout(exportTimeout(cfg)),
		otlpmetrichttp.WithHTTPClient(httpClient(cfg, collect.SignalMetrics, nil)),
	)
	if err != nil {
		return nil, err
	}
	interval := cfg.MetricsInterval
	if interval <= 0 {
		interval = time.Duration(collect.DefaultMetricsIntervalMS) * time.Millisecond
	}
	counted := &countingMetricExporter{
		Exporter: exp, status: cfg.Status, warn: newWarnEvery(cfg.Logf, "metric export failed: %v"),
		resource: exportedResource(res),
	}
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(counted,
			sdkmetric.WithInterval(interval), sdkmetric.WithTimeout(exportTimeout(cfg)))),
		sdkmetric.WithView(keepView),
	)
	if err := runtime.Start(runtime.WithMeterProvider(mp)); err != nil {
		_ = mp.Shutdown(ctx)
		return nil, err
	}
	if err := registerProcessMetrics(mp.Meter(meterName)); err != nil {
		_ = mp.Shutdown(ctx)
		return nil, err
	}
	return &metricsPipe{provider: mp}, nil
}

func (m *metricsPipe) flush(ctx context.Context) error { return m.provider.ForceFlush(ctx) }

func (m *metricsPipe) shutdown(ctx context.Context) error { return m.provider.Shutdown(ctx) }

// registerProcessMetrics registers the add-on's own reader: process CPU
// time (user and system), resident memory where it is cheap to read, and the
// GC count and total pause.
func registerProcessMetrics(m metric.Meter) error {
	cpu, err := m.Float64ObservableCounter("process.cpu.time",
		metric.WithUnit("s"), metric.WithDescription("CPU time this process used, by mode."))
	if err != nil {
		return err
	}
	gcCount, err := m.Int64ObservableCounter("process.runtime.go.gc.count",
		metric.WithUnit("{gc_cycle}"), metric.WithDescription("Completed GC cycles."))
	if err != nil {
		return err
	}
	gcPause, err := m.Int64ObservableCounter("process.runtime.go.gc.pause_total_ns",
		metric.WithUnit("ns"), metric.WithDescription("Total GC stop-the-world pause."))
	if err != nil {
		return err
	}
	insts := []metric.Observable{cpu, gcCount, gcPause}
	var rss metric.Int64ObservableUpDownCounter
	if _, ok := residentBytes(); ok {
		rss, err = m.Int64ObservableUpDownCounter("process.memory.usage",
			metric.WithUnit("By"), metric.WithDescription("Resident memory of this process."))
		if err != nil {
			return err
		}
		insts = append(insts, rss)
	}
	user := metric.WithAttributeSet(attribute.NewSet(attribute.String("cpu.mode", "user")))
	system := metric.WithAttributeSet(attribute.NewSet(attribute.String("cpu.mode", "system")))
	_, err = m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		if u, s, ok := cpuSeconds(); ok {
			o.ObserveFloat64(cpu, u, user)
			o.ObserveFloat64(cpu, s, system)
		}
		var ms goruntime.MemStats
		goruntime.ReadMemStats(&ms)
		o.ObserveInt64(gcCount, int64(ms.NumGC))
		o.ObserveInt64(gcPause, int64(min(ms.PauseTotalNs, uint64(1<<63-1))))
		if rss != nil {
			if b, ok := residentBytes(); ok {
				o.ObserveInt64(rss, b)
			}
		}
		return nil
	}, insts...)
	return err
}

// countingMetricExporter counts metric exports and always asks for
// cumulative temporality (the server ignores delta points). A refused
// export is not an error to OpenTelemetry: the state says it.
type countingMetricExporter struct {
	sdkmetric.Exporter
	status   *collect.Status
	warn     *warnEvery
	resource *resource.Resource // the resource, the forbidden attributes dropped
}

// Temporality is cumulative for every instrument, whatever
// OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE says.
func (*countingMetricExporter) Temporality(sdkmetric.InstrumentKind) metricdata.Temporality {
	return metricdata.CumulativeTemporality
}

// Export exports and counts.
func (c *countingMetricExporter) Export(ctx context.Context, rm *metricdata.ResourceMetrics) error {
	if rm != nil && c.resource != nil {
		out := *rm
		out.Resource = c.resource
		rm = &out
	}
	err := c.Exporter.Export(ctx, rm)
	var ref *refusal
	switch {
	case err == nil:
		c.status.MetricsExport(true)
	case errors.As(err, &ref) && ref.kind == refusedSignal:
	case errors.As(err, &ref):
		c.status.MetricsExport(false)
	default:
		c.status.MetricsExport(false)
		c.warn.log(err)
	}
	return nil
}
