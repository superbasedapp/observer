package apm

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/superbasedapp/observer/sdk/go/internal/collect"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	"go.opentelemetry.io/otel/trace"
)

// logsPipe is the running log collector: the engine that decides, a logger
// provider per process, a bounded queue and the drop summary timer.
type logsPipe struct {
	cfg      collect.Config
	engine   *collect.Engine
	provider *sdklog.LoggerProvider
	queue    *queueProcessor
	loggers  sync.Map // scope name -> log.Logger
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
}

// startLogs builds the log pipeline: the OTLP exporter to the gateway's
// /v1/logs, the bounded queue and the summary timer.
func startLogs(ctx context.Context, cfg collect.Config, res *resource.Resource) (*logsPipe, error) {
	exp, err := otlploghttp.New(ctx,
		otlploghttp.WithEndpointURL(cfg.LogsURL),
		otlploghttp.WithHeaders(cfg.Headers),
		otlploghttp.WithTimeout(exportTimeout(cfg)),
		otlploghttp.WithHTTPClient(logsClient(cfg)),
	)
	if err != nil {
		return nil, err
	}
	q := newQueueProcessor(exp, cfg.Engine, cfg.Status, newWarnEvery(cfg.Logf, "log export failed: %v"))
	p := &logsPipe{
		cfg: cfg, engine: cfg.Engine, queue: q,
		provider: sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(q)),
		stop:     make(chan struct{}), done: make(chan struct{}),
	}
	// The queue outlives Init: it keeps ctx's values, never its cancel.
	go q.loop(context.WithoutCancel(ctx))
	go p.summaryLoop()
	return p, nil
}

// logsClient is the log exporter's client; it drops the forbidden resource
// attributes OTEL_RESOURCE_ATTRIBUTES would bring back.
func logsClient(cfg collect.Config) *http.Client {
	c := httpClient(cfg, collect.SignalLogs, cfg.Engine)
	if environmentForbidden() {
		c.Transport.(*refusalTransport).stripLogsResource = true
	}
	return c
}

func exportTimeout(cfg collect.Config) time.Duration {
	if cfg.ExportTimeout > 0 {
		return cfg.ExportTimeout
	}
	return 10 * time.Second
}

func (p *logsPipe) logger(scope string) log.Logger {
	if l, ok := p.loggers.Load(scope); ok {
		return l.(log.Logger)
	}
	l, _ := p.loggers.LoadOrStore(scope, p.provider.Logger(scope))
	return l.(log.Logger)
}

// offer runs one record through the engine and emits it when selected.
func (p *logsPipe) offer(ctx context.Context, r collect.Record) {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() && sc.IsSampled() {
		r.TraceID = sc.TraceID().String()
	}
	if out, ok := p.engine.Offer(r); ok {
		p.emit(ctx, out)
	}
}

// emit hands one shaped record to the provider; the trace and span ids come
// from ctx.
func (p *logsPipe) emit(ctx context.Context, o collect.Out) {
	var r log.Record
	r.SetTimestamp(o.Time)
	r.SetObservedTimestamp(time.Now())
	r.SetSeverity(log.Severity(o.Severity))
	r.SetSeverityText(o.SeverityText)
	if o.Body != nil {
		r.SetBody(attribute.StringValue(*o.Body))
	}
	for _, a := range o.Attrs {
		if a.IsInt {
			r.AddAttributes(attribute.Int64(a.Key, a.Int))
		} else {
			r.AddAttributes(attribute.String(a.Key, a.Str))
		}
	}
	p.logger(o.Scope).Emit(ctx, r)
}

// summaryLoop emits the drop summary every minute when anything was
// dropped.
func (p *logsPipe) summaryLoop() {
	defer close(p.done)
	t := time.NewTicker(collect.SummaryInterval)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			p.summary()
		}
	}
}

func (p *logsPipe) summary() {
	if out, ok := p.engine.Summary(); ok {
		p.emit(context.Background(), out)
	}
}

func (p *logsPipe) flush(ctx context.Context) error {
	return p.queue.exportAll(ctx)
}

// shutdown stops the timer, sends the last summary, exports what is queued
// and stops the exporter.
func (p *logsPipe) shutdown(ctx context.Context) error {
	p.stopOnce.Do(func() { close(p.stop) })
	<-p.done
	p.summary()
	return p.provider.Shutdown(ctx)
}

// queueProcessor is the bounded queue (contract log_record queue): at most
// MaxQueueSize records wait; past that a record is dropped and counted
// queue_full. Batches of MaxExportBatchSize go every ScheduleDelay, or as
// soon as a batch is full.
type queueProcessor struct {
	exp    sdklog.Exporter
	engine *collect.Engine
	status *collect.Status
	warn   *warnEvery

	mu     sync.Mutex
	queue  []sdklog.Record
	closed bool

	exportMu sync.Mutex
	kick     chan struct{}
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
}

func newQueueProcessor(exp sdklog.Exporter, engine *collect.Engine, status *collect.Status, warn *warnEvery) *queueProcessor {
	return &queueProcessor{
		exp: exp, engine: engine, status: status, warn: warn,
		kick: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{}),
	}
}

// Enabled: the engine already decided.
func (q *queueProcessor) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }

// OnEmit queues a copy of the record, or drops and counts it when full.
func (q *queueProcessor) OnEmit(_ context.Context, r *sdklog.Record) error {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return nil
	}
	if len(q.queue) >= collect.MaxQueueSize {
		q.mu.Unlock()
		q.engine.QueueFull()
		return nil
	}
	q.queue = append(q.queue, r.Clone())
	full := len(q.queue) >= collect.MaxExportBatchSize
	q.mu.Unlock()
	if full {
		select {
		case q.kick <- struct{}{}:
		default:
		}
	}
	return nil
}

func (q *queueProcessor) loop(ctx context.Context) {
	defer close(q.done)
	t := time.NewTicker(collect.ScheduleDelay)
	defer t.Stop()
	for {
		select {
		case <-q.stop:
			return
		case <-t.C:
		case <-q.kick:
		}
		_ = q.exportAll(ctx)
	}
}

// take removes the next batch from the queue.
func (q *queueProcessor) take() []sdklog.Record {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := min(len(q.queue), collect.MaxExportBatchSize)
	if n == 0 {
		return nil
	}
	batch := make([]sdklog.Record, n)
	copy(batch, q.queue[:n])
	rest := copy(q.queue, q.queue[n:])
	clear(q.queue[rest:])
	q.queue = q.queue[:rest]
	return batch
}

// exportAll exports the queue, batch by batch.
func (q *queueProcessor) exportAll(ctx context.Context) error {
	q.exportMu.Lock()
	defer q.exportMu.Unlock()
	var first error
	for {
		batch := q.take()
		if batch == nil {
			return first
		}
		if err := q.export(ctx, batch); err != nil && first == nil {
			first = err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

// export sends one batch and counts the outcome: exported, paused (a pause
// met the batch), refused (the state says it) or a failed export.
func (q *queueProcessor) export(ctx context.Context, batch []sdklog.Record) error {
	n := len(batch)
	if q.engine.Paused() {
		q.engine.DropQueued(collect.DropPaused, n)
		return nil
	}
	err := q.exp.Export(ctx, batch)
	var ref *refusal
	switch {
	case err == nil:
		q.status.LogsExported(int64(n))
	case errors.As(err, &ref) && (ref.kind == refusedPaused || ref.kind == refusedSignal):
		return nil // the state and its one warning say it
	case errors.As(err, &ref):
		q.status.LogsFailedExport() // a plan refusal: noted as for traces
	default:
		q.status.LogsFailedExport()
		q.warn.log(err)
	}
	return err
}

// ForceFlush exports the queue.
func (q *queueProcessor) ForceFlush(ctx context.Context) error {
	return errors.Join(q.exportAll(ctx), q.exp.ForceFlush(ctx))
}

// Shutdown stops the timer, exports what is queued and stops the exporter.
func (q *queueProcessor) Shutdown(ctx context.Context) error {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.stopOnce.Do(func() { close(q.stop) })
	select {
	case <-q.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	return errors.Join(q.exportAll(ctx), q.exp.Shutdown(ctx))
}

// warnEvery writes one warning a minute at most.
type warnEvery struct {
	logf   func(slog.Level, string, ...any)
	format string
	mu     sync.Mutex
	last   time.Time
}

func newWarnEvery(logf func(slog.Level, string, ...any), format string) *warnEvery {
	return &warnEvery{logf: logf, format: format}
}

func (w *warnEvery) log(err error) {
	if w == nil || w.logf == nil {
		return
	}
	now := time.Now()
	w.mu.Lock()
	due := w.last.IsZero() || now.Sub(w.last) >= time.Minute
	if due {
		w.last = now
	}
	w.mu.Unlock()
	if due {
		w.logf(slog.LevelWarn, w.format, err)
	}
}
