package relaynet

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/marmutapp/superbased-observer/internal/httprelay"
	"github.com/marmutapp/superbased-observer/internal/netguard"
)

// The dialer's typed errors. Each wraps the cause's text, never the request's
// URL, headers or body.
var (
	// ErrRefused is a destination the dialer refused: a non-public address
	// (or one outside the single-org allow-list), a redirect, a non-https
	// URL. It also wraps netguard.ErrRefused when the guard refused.
	ErrRefused = errors.New("relaynet: destination refused")
	// ErrResponseTooLarge is a response body past the call's cap.
	ErrResponseTooLarge = errors.New("relaynet: the response is larger than the target's cap")
	// ErrTimeout is a call that did not complete inside its connect or total
	// timeout.
	ErrTimeout = errors.New("relaynet: the call timed out")
	// ErrUnavailable is a call that failed for any other network reason.
	ErrUnavailable = errors.New("relaynet: the target could not be reached")
	// ErrClientGone is a call whose caller went away (its context ended).
	ErrClientGone = errors.New("relaynet: the caller went away")
)

// Options configures a Client.
type Options struct {
	// Shared is true on a server that serves several organizations (a
	// pooled server): public addresses only, with no allowance at all, and
	// Policy is ignored.
	Shared bool
	// Policy is a single-organization server's policy; nil is
	// netguard.DefaultPolicy() (public addresses plus
	// [outbound].allow_private_cidrs). Tests admit a loopback server with it.
	Policy *netguard.Policy
	// EnvProxy honours the server's HTTP(S)_PROXY, as netguard.Client does.
	EnvProxy bool
	// RootCAs, when set, replaces the system roots (tests trust an
	// httptest TLS server with it). Nil is the system pool.
	RootCAs *x509.CertPool
	// ConnectTimeout, Timeout and MaxResponseBytes are a call's defaults
	// when its Request names none; each is capped at the httprelay bounds.
	ConnectTimeout   time.Duration
	Timeout          time.Duration
	MaxResponseBytes int64

	// dial, when set, replaces the guarded dial (tests only, to hold a
	// connection attempt open); the guard is bypassed only in such a test.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Client sends relayed calls. It is safe for concurrent use; build one per
// server.
type Client struct {
	http             *http.Client
	connectTimeout   time.Duration
	timeout          time.Duration
	maxResponseBytes int64
}

// connectKey carries a call's connect timeout to the dial.
type connectKey struct{}

// New builds a Client: netguard's guarded client under the placement's
// policy, refusing every redirect, with a per-call connect timeout.
func New(o Options) *Client {
	policy := netguard.Policy{}
	if !o.Shared {
		policy = netguard.DefaultPolicy()
		if o.Policy != nil {
			policy = *o.Policy
		}
	}
	c := &Client{
		connectTimeout:   bound(o.ConnectTimeout, httprelay.DefaultConnectTimeout, httprelay.MaxTimeout),
		timeout:          bound(o.Timeout, httprelay.DefaultTimeout, httprelay.MaxTimeout),
		maxResponseBytes: boundBytes(o.MaxResponseBytes, httprelay.DefaultMaxResponseBytes),
	}
	hc := netguard.NewClient(netguard.Options{
		Policy: policy,
		// The client's own ceiling; each call's deadline is its context's.
		Timeout:      httprelay.MaxTimeout,
		DialTimeout:  httprelay.MaxTimeout,
		MaxRedirects: -1,
		EnvProxy:     o.EnvProxy,
		Hint:         "a relay target must resolve to a public address",
	})
	if tr, ok := hc.Transport.(*http.Transport); ok {
		inner := tr.DialContext
		if o.dial != nil {
			inner = o.dial
		}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if d, ok := ctx.Value(connectKey{}).(time.Duration); ok && d > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, d)
				defer cancel()
			}
			return inner(ctx, network, addr)
		}
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.RootCAs}
		tr.ResponseHeaderTimeout = 0
	}
	c.http = hc
	return c
}

// bound returns v, or def when v <= 0, capped at ceil.
func bound(v, def, ceil time.Duration) time.Duration {
	if v <= 0 {
		v = def
	}
	return min(v, ceil)
}

// boundBytes returns v, or def when v <= 0, capped at the httprelay ceiling.
func boundBytes(v, def int64) int64 {
	if v <= 0 {
		v = def
	}
	return min(v, httprelay.MaxResponseBytesCeiling)
}

// Request is one relayed call. Header already holds exactly what may leave
// the gateway (httprelay.RequestHeaders plus the credential header).
type Request struct {
	Method string
	URL    string
	Header http.Header
	Body   []byte
	// ConnectTimeout, Timeout and MaxResponseBytes are the target's bounds
	// (0: the client's default; each capped at the httprelay bounds).
	ConnectTimeout   time.Duration
	Timeout          time.Duration
	MaxResponseBytes int64
}

// Response is a relayed call's answer: the status, the headers and the
// whole body (read under the cap), and the call's Outcome, which is set
// whether or not Do returned an error.
type Response struct {
	Status  int
	Header  http.Header
	Body    []byte
	Outcome httprelay.Outcome
}

// Do sends rq and reads the whole answer. On an error Response.Outcome still
// says whether anything was sent (httprelay.BookingFor).
func (c *Client) Do(ctx context.Context, rq Request) (Response, error) {
	u, err := url.Parse(rq.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return Response{Outcome: httprelay.OutcomeRefusedBeforeSend}, fmt.Errorf("%w: a relay call goes only to an https URL", ErrRefused)
	}
	timeout := bound(rq.Timeout, c.timeout, httprelay.MaxTimeout)
	connect := bound(rq.ConnectTimeout, c.connectTimeout, timeout)
	maxBytes := boundBytes(rq.MaxResponseBytes, c.maxResponseBytes)

	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var sent atomic.Bool
	callCtx = httptrace.WithClientTrace(callCtx, &httptrace.ClientTrace{
		WroteHeaders: func() { sent.Store(true) },
	})
	callCtx = context.WithValue(callCtx, connectKey{}, connect)

	var body io.Reader = http.NoBody
	if len(rq.Body) > 0 {
		body = bytes.NewReader(rq.Body)
	}
	req, err := http.NewRequestWithContext(callCtx, rq.Method, u.String(), body)
	if err != nil {
		return Response{Outcome: httprelay.OutcomeRefusedBeforeSend}, fmt.Errorf("%w: the request could not be built", ErrUnavailable)
	}
	req.Header = rq.Header.Clone()
	if req.Header == nil {
		req.Header = http.Header{}
	}
	req.ContentLength = int64(len(rq.Body))

	resp, err := c.http.Do(req)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		// A response beside the error is a redirect the dialer refused to
		// follow: the request was sent.
		wasSent := resp != nil || sent.Load()
		return Response{Outcome: outcomeOf(ctx, err, wasSent)}, classify(ctx, err, wasSent)
	}
	defer func() { _ = resp.Body.Close() }()
	out := Response{Status: resp.StatusCode, Header: resp.Header, Outcome: httprelay.OutcomeSent}
	if resp.ContentLength > maxBytes {
		out.Outcome = httprelay.OutcomeResponseTooLarge
		return out, fmt.Errorf("%w (%d bytes)", ErrResponseTooLarge, maxBytes)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		out.Outcome = outcomeOf(ctx, err, true)
		return out, classify(ctx, err, true)
	}
	if int64(len(b)) > maxBytes {
		out.Outcome = httprelay.OutcomeResponseTooLarge
		return out, fmt.Errorf("%w (%d bytes)", ErrResponseTooLarge, maxBytes)
	}
	out.Body = b
	return out, nil
}

// failureRule is one row of failureRules: how a failed call ended.
type failureRule struct {
	name string
	// when matches the failure: the caller's context, the error and
	// whether the request was sent (or a response, a redirect, came back).
	when func(caller context.Context, err error, sent bool) bool
	// outcome is the booking outcome; refusedErr the typed error.
	outcome httprelay.Outcome
	err     error
}

// failureRules classify a failed call, top-down; the first match wins. The
// guard's refusal before anything was sent, a redirect refused after the
// request was sent, the caller going away, a timeout, and any other
// failure, each split by whether the request had left.
var failureRules = []failureRule{
	{"refused_before_send", func(_ context.Context, err error, sent bool) bool {
		return !sent && errors.Is(err, netguard.ErrRefused)
	}, httprelay.OutcomeRefusedBeforeSend, ErrRefused},
	{"redirect_refused", func(_ context.Context, err error, sent bool) bool {
		return sent && errors.Is(err, netguard.ErrRefused)
	}, httprelay.OutcomeRedirectRefused, ErrRefused},
	{"client_gone_before_send", func(caller context.Context, _ error, sent bool) bool {
		return !sent && caller.Err() != nil
	}, httprelay.OutcomeRefusedBeforeSend, ErrClientGone},
	{"client_gone_after_send", func(caller context.Context, _ error, sent bool) bool {
		return sent && caller.Err() != nil
	}, httprelay.OutcomeClientGoneAfterSend, ErrClientGone},
	{"timeout_before_send", func(_ context.Context, err error, sent bool) bool {
		return !sent && isTimeout(err)
	}, httprelay.OutcomeRefusedBeforeSend, ErrTimeout},
	{"timeout_after_send", func(_ context.Context, err error, sent bool) bool {
		return sent && isTimeout(err)
	}, httprelay.OutcomeTimeoutAfterSend, ErrTimeout},
	{"unavailable_before_send", func(_ context.Context, _ error, sent bool) bool {
		return !sent
	}, httprelay.OutcomeRefusedBeforeSend, ErrUnavailable},
	{
		"error_after_send", func(context.Context, error, bool) bool { return true },
		httprelay.OutcomeErrorAfterSend, ErrUnavailable,
	},
}

// matchFailure walks failureRules.
func matchFailure(caller context.Context, err error, sent bool) failureRule {
	for _, r := range failureRules {
		if r.when(caller, err, sent) {
			return r
		}
	}
	return failureRules[len(failureRules)-1]
}

func outcomeOf(caller context.Context, err error, sent bool) httprelay.Outcome {
	return matchFailure(caller, err, sent).outcome
}

// classify returns the typed error of a failed call, carrying the cause's
// text without the request URL (url.Error's Op and URL are dropped).
func classify(caller context.Context, err error, sent bool) error {
	r := matchFailure(caller, err, sent)
	cause := err
	var ue *url.Error
	if errors.As(err, &ue) {
		cause = ue.Err
	}
	if errors.Is(cause, netguard.ErrRefused) {
		return fmt.Errorf("%w: %w", r.err, cause)
	}
	return fmt.Errorf("%w: %v", r.err, cause) //nolint:errorlint // deliberate: only a netguard refusal stays matchable (above); other causes are text only
}

// isTimeout reports whether err is a deadline: the call's own, the
// connect's, or a network timeout.
func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
