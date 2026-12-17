package secsurfacenet

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"
)

// TestFixedHostDialLetsOnlyTheConfiguredProxyThrough: behind a proxy on the
// person's own machine the download dials that proxy, and only it; every
// other loopback address stays refused.
func TestFixedHostDialLetsOnlyTheConfiguredProxyThrough(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	proxyAt := ln.Addr().String()
	proxy := func(*http.Request) (*url.URL, error) { return &url.URL{Scheme: "http", Host: proxyAt}, nil }
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()

	for _, tc := range []struct {
		name   string
		proxy  func(*http.Request) (*url.URL, error)
		addr   string
		refuse bool
	}{
		{"the configured proxy", proxy, proxyAt, false},
		{"another loopback address with a proxy set", proxy, other.Addr().String(), true},
		{"the same address with no proxy set", nil, proxyAt, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := fixedHostDial("https://github.com/x.tar.gz", tc.proxy)(context.Background(), "tcp", tc.addr)
			if c != nil {
				_ = c.Close()
			}
			if got := errors.Is(err, ErrRefused); got != tc.refuse {
				t.Fatalf("refused = %v (%v), want %v", got, err, tc.refuse)
			}
		})
	}
}
