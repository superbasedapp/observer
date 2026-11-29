package mcpegress

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

// TestConnectProxyAllowFunc (lane W3-CODEMODE): the dynamic exact-authority
// unlock admits a bridge listener for as long as the set names it, and
// nothing else: another loopback port stays refused, the set changing takes
// effect on the next CONNECT, and link-local / metadata is never admitted.
func TestConnectProxyAllowFunc(t *testing.T) {
	bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("hi")) }))
	defer bridge.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer other.Close()
	bridgeAuth := strings.TrimPrefix(bridge.URL, "http://")
	otherAuth := strings.TrimPrefix(other.URL, "http://")
	var allowed atomic.Pointer[map[string]bool]
	allowed.Store(&map[string]bool{bridgeAuth: true, "meta.example:80": true})
	resolver := func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "meta.example" {
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	p := NewConnectProxy(ConnectProxyOptions{Resolver: resolver, AllowFunc: func(a string) bool { return (*allowed.Load())[a] }})
	ctx := context.Background()
	if _, _, err := p.Check(ctx, bridgeAuth); err != nil {
		t.Fatalf("the bridged authority was refused: %v", err)
	}
	if _, _, err := p.Check(ctx, otherAuth); !errors.Is(err, ErrEgressRefused) {
		t.Fatalf("another loopback port was admitted: %v", err)
	}
	if _, _, err := p.Check(ctx, "meta.example:80"); !errors.Is(err, ErrEgressRefused) {
		t.Fatalf("a metadata address was admitted through the allow func: %v", err)
	}
	allowed.Store(&map[string]bool{})
	if _, _, err := p.Check(ctx, bridgeAuth); !errors.Is(err, ErrEgressRefused) {
		t.Fatalf("a server no longer bridged is still admitted: %v", err)
	}
	// The static list and the func compose.
	host, port, _ := net.SplitHostPort(otherAuth)
	q := NewConnectProxy(ConnectProxyOptions{Allow: []string{net.JoinHostPort(host, port)}, AllowFunc: func(string) bool { return false }})
	if _, _, err := q.Check(ctx, otherAuth); err != nil {
		t.Fatalf("the static allow list stopped working beside a func: %v", err)
	}
}
