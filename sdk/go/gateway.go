package superbased

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// The AI gateway's headers (contract cost-source.md section 4, budgets).
const (
	HeaderRequestID = "X-SBO-Request-Id"
	HeaderUser      = "X-Superbased-User"
	HeaderService   = "X-Superbased-Service"
	maxRequestIDLen = 256
	maxAppIDLen     = 512
)

// StampGatewayRequestID sets request_id on sp from the AI gateway's
// X-SBO-Request-Id response header (default span: the one in ctx), so the org
// joins the gateway's exact cost to the span. It returns true when it stamped;
// a missing header, a span that already has request_id or a non-recording span
// stamps nothing.
func StampGatewayRequestID(ctx context.Context, h http.Header, sp trace.Span) bool {
	if h == nil {
		return false
	}
	rid := strings.TrimSpace(h.Get(HeaderRequestID))
	if rid == "" {
		return false
	}
	if sp == nil {
		sp = trace.SpanFromContext(ctx)
	}
	if !sp.IsRecording() || spanHas(sp, keyRequestID) {
		return false
	}
	if len(rid) > maxRequestIDLen {
		rid = rid[:maxRequestIDLen]
	}
	sp.SetAttributes(attribute.String(keyRequestID, rid))
	return true
}

// appValue is a header-safe identity value: printable ASCII, at most 512
// bytes; "" otherwise.
func appValue(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > maxAppIDLen {
		return ""
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return ""
		}
	}
	return v
}

// GatewayHeaders are the headers a request to the AI gateway should carry
// now: X-Superbased-User (the request scope's end user, else Init's), a
// client-minted X-SBO-Request-Id and the traceparent of the span in ctx (so
// the organization joins the call to that span even without the request id).
// A value that is empty or not header-safe is left out. It never carries
// X-Superbased-Service: without the call's URL it cannot know the call goes
// to the machine's local app lane, and the organization's AI gateway refuses
// a service the key is not bound to (400 invalid_app_identity). Use
// GatewayHeadersFor with the URL to get it on the lane.
func GatewayHeaders(ctx context.Context) map[string]string {
	return GatewayHeadersFor(ctx, "")
}

// GatewayHeadersFor is GatewayHeaders for a request to rawURL: it also
// carries X-Superbased-Service (the service the app's spans carry, which app
// budget caps bind on) when rawURL is the machine's local app lane
// (SendsServiceHeader), and only then.
func GatewayHeadersFor(ctx context.Context, rawURL string) map[string]string {
	out := map[string]string{HeaderRequestID: "sdk-" + randomHex(16)}
	user, _ := CurrentAttributes(ctx)["user"].(string)
	if user == "" {
		if s := CurrentSettings(); s != nil {
			user = s.User
		}
	}
	if v := appValue(user); v != "" {
		out[HeaderUser] = v
	}
	if rawURL != "" && SendsServiceHeader(rawURL) {
		if v := appValue(admitServiceName()); v != "" {
			out[HeaderService] = v
		}
	}
	if tp := Traceparent(ctx); tp != "" {
		out[HeaderTraceparent] = tp
	}
	return out
}

// gatewayTransport is GatewayTransport's RoundTripper.
type gatewayTransport struct{ base http.RoundTripper }

// GatewayTransport wraps base (nil: http.DefaultTransport) for model calls
// that go through the organization's AI gateway: it adds GatewayHeaders that
// the request does not already carry (X-Superbased-Service only on the
// machine's local app lane, SendsServiceHeader), and stamps the answer's X-SBO-Request-Id
// as request_id on the span in the request's context. Use it as the
// Transport of the http.Client your model SDK takes (for example the OpenAI
// Go SDK's option.WithHTTPClient).
func GatewayTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &gatewayTransport{base}
}

// SendsServiceHeader reports whether a request to rawURL goes to the
// machine's local app lane (a loopback host, a /up/<lane> path), the one
// gateway that takes the service from the request. The organization's AI
// gateway takes it from the key's binding (an app key is bound to its app's
// service), so GatewayTransport never sends X-Superbased-Service there: a
// name the key is not bound to is refused (400 invalid_app_identity, naming
// the bound service).
func SendsServiceHeader(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return isLoopbackURL(rawURL) && strings.HasPrefix(u.Path, "/up/")
}

func (g *gatewayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	r := req.Clone(ctx)
	rawURL := ""
	if r.URL != nil {
		rawURL = r.URL.String()
	}
	for k, v := range GatewayHeadersFor(ctx, rawURL) {
		if r.Header.Get(k) == "" {
			r.Header.Set(k, v)
		}
	}
	resp, err := g.base.RoundTrip(r)
	if err == nil && resp != nil {
		StampGatewayRequestID(ctx, resp.Header, nil)
	}
	return resp, err
}
