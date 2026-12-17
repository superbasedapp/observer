package apm

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/superbasedapp/observer/sdk/go/internal/collect"
)

func init() { collect.Register(addon{}) }

// addon is the add-on's entry point, registered with the core.
type addon struct{}

// current is the running log pipeline, nil while logs are off.
var current atomic.Pointer[logsPipe]

// Start starts the collectors cfg asks for.
func (addon) Start(ctx context.Context, cfg collect.Config) (collect.Running, error) {
	res := buildResource(cfg.Resource)
	r := &running{}
	if cfg.Metrics {
		m, err := startMetrics(ctx, cfg, res)
		if err != nil {
			return nil, err
		}
		r.metrics = m
	}
	if cfg.Logs && cfg.Engine != nil {
		l, err := startLogs(ctx, cfg, res)
		if err != nil {
			if r.metrics != nil {
				_ = r.metrics.shutdown(ctx)
			}
			return nil, err
		}
		r.logs = l
		current.Store(l)
		routeOTel(l)
	}
	return r, nil
}

// running is the started collectors.
type running struct {
	logs    *logsPipe
	metrics *metricsPipe
}

// Flush exports the queued log records and the current metrics.
func (r *running) Flush(ctx context.Context) error {
	var errs []error
	if r.logs != nil {
		errs = append(errs, r.logs.flush(ctx))
	}
	if r.metrics != nil {
		errs = append(errs, r.metrics.flush(ctx))
	}
	return errors.Join(errs...)
}

// Shutdown sends the last drop summary, flushes and stops.
func (r *running) Shutdown(ctx context.Context) error {
	var errs []error
	if r.logs != nil {
		current.CompareAndSwap(r.logs, nil)
		errs = append(errs, r.logs.shutdown(ctx))
	}
	if r.metrics != nil {
		errs = append(errs, r.metrics.shutdown(ctx))
	}
	return errors.Join(errs...)
}
