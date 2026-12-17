package apm

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/superbasedapp/observer/sdk/go/internal/collect"
	"go.opentelemetry.io/otel/attribute"
	collogpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	"google.golang.org/protobuf/proto"
)

// maxRefusalBody bounds the refusal body read.
const maxRefusalBody = 64 << 10

// refusalKind is what a refused export means.
type refusalKind int

const (
	refusedPaused refusalKind = iota // logs share used: logs pause
	refusedSignal                    // 403: the key or organization refuses the signal
	refusedPlan                      // the plan refuses AI Apps ingest
)

// refusal is the error the transport gives the exporter for a refusal, so
// the exporter does not retry it.
type refusal struct {
	kind   refusalKind
	status int
}

func (r *refusal) Error() string {
	switch r.kind {
	case refusedPaused:
		return "logs paused: the organization's logs share is used"
	case refusedSignal:
		return "the key or organization does not accept this signal"
	}
	return http.StatusText(r.status) + ": the organization's plan refused the export"
}

// refusalTransport reads the gateway's refusals before the exporter does:
// 429 planea_logs_quota_exceeded pauses logs, a plan refusal is handled as
// for traces, any other 403 refuses the signal. While logs are paused or a
// signal is refused, nothing is sent.
type refusalTransport struct {
	base   http.RoundTripper
	signal string
	engine *collect.Engine // logs only
	status *collect.Status
	plan   func(what string, status int, body []byte, header http.Header) bool
	// stripLogsResource drops the forbidden resource attributes from a log
	// export's body (OTEL_RESOURCE_ATTRIBUTES named one).
	stripLogsResource bool
}

// RoundTrip sends req unless the signal is paused or refused.
func (t *refusalTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.engine != nil && t.engine.Paused() {
		closeBody(req)
		return nil, &refusal{kind: refusedPaused, status: http.StatusTooManyRequests}
	}
	if t.status.State(t.signal) == collect.StateSignalRefused {
		closeBody(req)
		return nil, &refusal{kind: refusedSignal, status: http.StatusForbidden}
	}
	if t.stripLogsResource {
		var err error
		if req, err = stripLogsRequest(req); err != nil {
			return nil, err
		}
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil || (resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusTooManyRequests) {
		return resp, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxRefusalBody))
	_ = resp.Body.Close()
	switch {
	case t.engine != nil && collect.IsLogsQuota(resp.StatusCode, body):
		t.engine.Pause(collect.PauseFor(resp.Header, body, t.engine.Now()))
		return nil, &refusal{kind: refusedPaused, status: resp.StatusCode}
	case t.plan != nil && t.plan(t.signal+" export", resp.StatusCode, body, resp.Header):
		return nil, &refusal{kind: refusedPlan, status: resp.StatusCode}
	case resp.StatusCode == http.StatusForbidden:
		t.status.Refuse(t.signal, collect.RefusedWarning(t.signal))
		return nil, &refusal{kind: refusedSignal, status: resp.StatusCode}
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

func closeBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}

// httpClient is the exporters' client: the refusal transport, proxies from
// the environment, and no redirect (the credential goes only to the
// gateway).
func httpClient(cfg collect.Config, signal string, engine *collect.Engine) *http.Client {
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = http.ProxyFromEnvironment
	timeout := cfg.ExportTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Transport: &refusalTransport{
			base: base, signal: signal, engine: engine, status: cfg.Status, plan: cfg.NotePlanRefusal,
		},
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// stripLogsRequest is req with the forbidden attributes dropped from every
// resource of its OTLP logs body (gzip or not).
func stripLogsRequest(req *http.Request) (*http.Request, error) {
	if req.Body == nil {
		return req, nil
	}
	raw, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, err
	}
	gz := req.Header.Get("Content-Encoding") == "gzip"
	body := raw
	if gz {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		if body, err = io.ReadAll(zr); err != nil {
			return nil, err
		}
	}
	var msg collogpb.ExportLogsServiceRequest
	if err := proto.Unmarshal(body, &msg); err != nil {
		return nil, err
	}
	for _, rl := range msg.ResourceLogs {
		if res := rl.GetResource(); res != nil {
			res.Attributes = slices.DeleteFunc(res.Attributes, func(kv *commonpb.KeyValue) bool {
				return forbiddenResourceKeys[attribute.Key(kv.GetKey())]
			})
		}
	}
	if body, err = proto.Marshal(&msg); err != nil {
		return nil, err
	}
	if gz {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		if _, err := zw.Write(body); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		body = b.Bytes()
	}
	out := req.Clone(req.Context())
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	return out, nil
}
