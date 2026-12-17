package secsurfacenet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secdast"
	"github.com/marmutapp/superbased-observer/internal/secsurface"
)

// hostNet is one host bound to its checked address.
type hostNet struct {
	name string
	addr netip.Addr
	b    *secsurface.Budget
	w    wire

	mu   sync.Mutex
	last time.Time
}

// take counts one request against the budget and waits for its turn at
// the host's rate.
func (h *hostNet) take(ctx context.Context) error {
	if !h.b.Take() {
		return secsurface.ErrLimit
	}
	gap := time.Duration(float64(time.Second) / h.b.Rate())
	h.mu.Lock()
	next := h.last.Add(gap)
	now := time.Now()
	if next.Before(now) {
		next = now
	}
	h.last = next
	h.mu.Unlock()
	if wait := time.Until(next); wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

// dial opens one counted connection to the checked address on port.
func (h *hostNet) dial(ctx context.Context, port int) (net.Conn, error) {
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("%w: port %d", ErrRefused, port)
	}
	if err := h.take(ctx); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	return h.w.dial(ctx, netip.AddrPortFrom(h.addr, uint16(port)))
}

// Connect opens and closes one connection. A connection the host actively
// refused is wrapped in secsurface.ErrPortClosed; a timeout is not.
func (h *hostNet) Connect(ctx context.Context, port int) error {
	c, err := h.dial(ctx, port)
	if err != nil {
		if connRefused(err) {
			return fmt.Errorf("%w: %w", secsurface.ErrPortClosed, err)
		}
		return err
	}
	return c.Close()
}

// connRefused reports a TCP reset to the connect: ECONNREFUSED, or
// WSAECONNREFUSED (10061) on Windows, where syscall.ECONNREFUSED is not
// what the socket returns.
func connRefused(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == 10061
}

// TLS makes a handshake on port and one capped at TLS 1.1, and reports what
// the certificate says. The chain is checked against the system roots at a
// time inside the certificate's dates (the date checks report expiry), and
// the name separately.
func (h *hostNet) TLS(ctx context.Context, port int) (secsurface.CertFacts, error) {
	var f secsurface.CertFacts
	state, err := h.handshake(ctx, port, tls.VersionTLS12, tls.VersionTLS13)
	if err != nil {
		return f, err
	}
	if len(state.PeerCertificates) == 0 {
		return f, fmt.Errorf("no certificate")
	}
	leaf := state.PeerCertificates[0]
	f.Version = state.Version
	f.NotBefore, f.NotAfter = leaf.NotBefore, leaf.NotAfter
	for _, n := range leaf.DNSNames {
		f.Names = append(f.Names, strings.ToLower(n))
	}
	f.Issuer = leaf.Issuer.CommonName
	if f.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
		f.Issuer = leaf.Issuer.Organization[0]
	}
	f.NameMatches = leaf.VerifyHostname(h.name) == nil
	inter := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	mid := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
	_, verr := leaf.Verify(x509.VerifyOptions{Intermediates: inter, CurrentTime: mid})
	f.Trusted = verr == nil
	if _, err := h.handshake(ctx, port, tls.VersionTLS10, tls.VersionTLS11); err == nil {
		f.OldTLS = true
		f.OldTLSChecked = true
	} else if !errors.Is(err, secsurface.ErrLimit) && ctx.Err() == nil {
		f.OldTLSChecked = true
	}
	return f, nil
}

func (h *hostNet) handshake(ctx context.Context, port int, minV, maxV uint16) (tls.ConnectionState, error) {
	c, err := h.dial(ctx, port)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(RequestTimeout))
	tc := tls.Client(c, &tls.Config{
		ServerName: h.name,
		MinVersion: minV,
		MaxVersion: maxV,
		// The chain, the dates and the name are checked from the facts and
		// reported as findings; a bad certificate must not hide the rest.
		InsecureSkipVerify: true, //nolint:gosec // G402: the certificate is inspected and reported, never trusted for a secret; nothing secret is sent.
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return tc.ConnectionState(), nil
}

// client is an HTTP client that reaches only this host's checked address
// on port: one counted connection per request (no keep-alive), no proxy, no
// cookie jar, no redirect.
func (h *hostNet) client(port int) *http.Client {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if _, p, err := net.SplitHostPort(addr); err != nil || p != strconv.Itoa(port) {
				return nil, fmt.Errorf("%w: dial to %q is not the checked port", ErrRefused, addr)
			}
			return h.dial(ctx, port)
		},
		TLSClientConfig: &tls.Config{
			ServerName:         h.name,
			MinVersion:         tls.VersionTLS10,
			InsecureSkipVerify: true, //nolint:gosec // G402: certificate problems are reported by TLS(); nothing secret is sent.
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		TLSHandshakeTimeout:    RequestTimeout,
		ResponseHeaderTimeout:  RequestTimeout,
		MaxResponseHeaderBytes: secdast.MaxHeaderBytes,
		ForceAttemptHTTP2:      false,
	}
	return &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       RequestTimeout,
	}
}

// do sends one request to this host and reads at most max bytes back.
func (h *hostNet) do(ctx context.Context, scheme string, port int, req *http.Request, max int) (*http.Response, []byte, bool, error) {
	if scheme != "http" && scheme != "https" {
		return nil, nil, false, fmt.Errorf("%w: scheme %q", ErrRefused, scheme)
	}
	if !strings.EqualFold(req.URL.Hostname(), h.name) || req.URL.User != nil {
		return nil, nil, false, fmt.Errorf("%w: %s is not the ticked host", ErrRefused, req.URL.Hostname())
	}
	req.URL.Scheme = scheme
	req.URL.Host = net.JoinHostPort(h.name, strconv.Itoa(port))
	req.Host = req.URL.Host
	if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
		req.Host = h.name
	}
	req.Header.Set("User-Agent", secsurface.UserAgent)
	req.Header.Del("Cookie")
	req.Header.Del("Authorization")
	req.Header.Del("Proxy-Authorization")
	res, err := h.client(port).Do(req.WithContext(ctx)) //nolint:gosec // G704: the client dials only this ticked host's checked address (h.dial pins it) and follows no redirect
	if err != nil {
		return nil, nil, false, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, int64(max)+1))
	if err != nil {
		return nil, nil, false, err
	}
	trunc := len(body) > max
	if trunc {
		body = body[:max]
	}
	return res, body, trunc, nil
}

// Get makes one GET of path.
func (h *hostNet) Get(ctx context.Context, scheme string, port int, path string, max int) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodGet, scheme+"://"+h.name+path, nil)
	if err != nil {
		return 0, nil, err
	}
	res, body, _, err := h.do(ctx, scheme, port, req, max)
	if err != nil {
		return 0, nil, err
	}
	return res.StatusCode, body, nil
}

// Fetch is the shared HTTP check table's lane for this host and port:
// same-origin redirects are followed (at most secdast.MaxRedirects), any
// other is reported and not followed.
func (h *hostNet) Fetch(scheme string, port int) secdast.Fetch {
	t := secdast.Target{Scheme: scheme, Host: h.name, Port: strconv.Itoa(port), Path: "/"}
	return func(ctx context.Context, r secdast.Request) secdast.Response {
		resp := secdast.Response{RequestID: r.ID, Path: r.Path}
		if !strings.HasPrefix(r.Path, "/") || strings.HasPrefix(r.Path, "//") || strings.ContainsAny(r.Path, " \r\n\t\\") {
			resp.Err = fmt.Sprintf("%v: %q is not an origin-relative path", ErrRefused, r.Path)
			return resp
		}
		path := r.Path
		for hop := 0; ; hop++ {
			req, err := http.NewRequest(http.MethodGet, t.URL(path), nil)
			if err != nil {
				resp.Err = err.Error()
				return resp
			}
			req.Header.Set("Accept", "*/*")
			if r.Origin == secdast.CanaryOrigin {
				req.Header.Set("Origin", r.Origin)
			}
			res, body, trunc, err := h.do(ctx, scheme, port, req, secdast.MaxBodyBytes)
			if err != nil {
				resp.Err = err.Error()
				return resp
			}
			resp.Path, resp.Status, resp.Body, resp.Truncated = path, res.StatusCode, body, trunc
			resp.Header = secdast.Header{}
			for k, v := range res.Header {
				resp.Header[strings.ToLower(k)] = append([]string(nil), v...)
			}
			loc := res.Header.Get("Location")
			if res.StatusCode < 300 || res.StatusCode > 399 || loc == "" {
				return resp
			}
			next, ok := t.SameOrigin(path, loc)
			if !ok {
				resp.OffOriginRedirect = true
				return resp
			}
			if hop >= secdast.MaxRedirects {
				return resp
			}
			path = next
		}
	}
}
