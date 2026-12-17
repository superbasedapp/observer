package seccloudapinet

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/seccloudapi"
)

// The provider API hosts, from each provider's API reference (and equal to
// seccloudapi.Hosts, pinned by a test).
var hosts = []string{
	"api.hetzner.cloud",
	"api.scaleway.com",
	"api.eu.ovhcloud.com",
	"api.ca.ovhcloud.com",
	"api.us.ovhcloud.com",
}

// AllowedHosts is the exact host allow-list.
func AllowedHosts() []string { return append([]string(nil), hosts...) }

// UserAgent names Observer on every request.
const UserAgent = "superbased-observer (cloud check)"

// Limits.
const (
	// MaxBody caps one answer.
	MaxBody = 16 << 20
	// RequestTimeout bounds one request.
	RequestTimeout = 60 * time.Second
)

// ErrNotAllowed is a URL outside the lane.
var ErrNotAllowed = errors.New("seccloudapinet: the address is not on the allow-list")

// Client is the lane: a seccloudapi.Fetcher.
type Client struct {
	http *http.Client
	// standIn is the one loopback origin a registered account named, if
	// any ("http://127.0.0.1:9000"); requests go only there then.
	standIn string
}

// New returns the lane's client. standIn is the account's local stand-in
// origin ("" for the provider's own API); anything but a loopback http(s)
// address is refused.
func New(standIn string) (*Client, error) {
	if standIn != "" {
		u, err := url.Parse(standIn)
		if err != nil || !loopback(u) {
			return nil, ErrNotAllowed
		}
		standIn = u.Scheme + "://" + u.Host
	}
	t := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	if standIn != "" {
		// A stand-in on this machine is never reached through a proxy.
		t.Proxy = nil
	}
	c := &Client{standIn: standIn}
	c.http = &http.Client{
		// Jar nil: no cookie is stored or sent. No redirect is followed: a
		// provider API that redirects is answered as is.
		Transport: t,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c, nil
}

func loopback(u *url.URL) bool {
	if (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return false
	}
	h := u.Hostname()
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

// Allowed reports whether raw is an address the client may read.
func (c *Client) Allowed(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return false
	}
	if c.standIn != "" {
		return u.Scheme+"://"+u.Host == c.standIn
	}
	return u.Scheme == "https" && slices.Contains(hosts, u.Hostname()) && (u.Port() == "" || u.Port() == "443")
}

// Get implements seccloudapi.Fetcher: one GET, the answer capped. An error
// is a transport failure and names only the host.
func (c *Client) Get(ctx context.Context, req seccloudapi.Request) (seccloudapi.Response, error) {
	if !c.Allowed(req.URL) {
		return seccloudapi.Response{}, ErrNotAllowed
	}
	u, _ := url.Parse(req.URL)
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, req.URL, nil)
	if err != nil {
		return seccloudapi.Response{}, fmt.Errorf("seccloudapinet: %s: the request could not be built", u.Hostname())
	}
	for k, v := range req.Header {
		r.Header.Set(k, v)
	}
	r.Header.Set("User-Agent", UserAgent)
	r.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(r)
	if err != nil {
		// The client's error holds the URL (no secret: sign-ins ride in
		// headers) and a proxy's user info; neither is passed on.
		return seccloudapi.Response{}, fmt.Errorf("seccloudapinet: %s could not be reached", u.Hostname())
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return seccloudapi.Response{}, fmt.Errorf("seccloudapinet: %s: the answer was cut off", u.Hostname())
	}
	if len(body) > MaxBody {
		// Over the cap: the answer is not read, so the read fails (not
		// checked), never a short list.
		return seccloudapi.Response{Status: 0}, fmt.Errorf("seccloudapinet: %s: the answer is over %d bytes", u.Hostname(), MaxBody)
	}
	return seccloudapi.Response{Status: resp.StatusCode, Body: body, Next: resp.Header.Get("X-Pagination-Cursor-Next")}, nil
}
