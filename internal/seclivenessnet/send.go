package seclivenessnet

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secliveness"
)

// Send sends r, which iss built, and returns the issuer's answer reduced to
// what the rules read. A request to any host but iss.Host, or one not in
// the table, is not sent (Failed).
func Send(ctx context.Context, iss secliveness.Issuer, r secliveness.Request) secliveness.Answer {
	if r.Host == "" || r.Host != iss.Host || !slices.Contains(secliveness.Hosts(), r.Host) {
		return secliveness.Answer{Failed: true}
	}
	ctx, cancel := context.WithTimeout(ctx, secliveness.Timeout)
	defer cancel()
	u := (&url.URL{Scheme: "https", Host: r.Host, Path: r.Path}).String()
	var body io.Reader
	if r.Body != "" {
		body = strings.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u, body)
	if err != nil {
		return secliveness.Answer{Failed: true}
	}
	for _, h := range r.Header {
		req.Header.Set(h.Name, h.Value)
	}
	resp, err := client().Do(req)
	if err != nil {
		return secliveness.Answer{Failed: true}
	}
	defer func() { _ = resp.Body.Close() }()
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, secliveness.MaxBody))
	a := secliveness.Answer{
		Status:      resp.StatusCode,
		Code:        iss.Code(buf),
		RateLimited: resp.Header.Get("Retry-After") != "" || resp.Header.Get("X-RateLimit-Remaining") == "0",
	}
	clear(buf)
	return a
}

// client is a fresh client per check: no proxy (an environment proxy is not
// honoured, so the request goes only to the issuer), no redirect followed
// (a 3xx is the answer, which says neither yes nor no), no cookie jar, no
// kept-alive connection, TLS 1.2 or later with the system's roots.
func client() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Timeout: secliveness.Timeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: secliveness.Timeout,
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
