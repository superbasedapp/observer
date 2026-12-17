//go:build linux || darwin || windows

package peerproc

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashauth"
)

// loopbackPair opens a real loopback connection and returns its two ends as
// the server saw them.
func loopbackPair(t *testing.T, network, addr string) (client, server netip.AddrPort) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("no %s listener: %v", network, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	c, err := net.Dial(network, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	srv := <-accepted
	t.Cleanup(func() { _ = srv.Close() })
	return netip.MustParseAddrPort(srv.RemoteAddr().String()), netip.MustParseAddrPort(srv.LocalAddr().String())
}

// TestOwnerOfARealLoopbackConnection: this process's own connection reads
// as this process's account, on IPv4 and (where offered) IPv6. On macOS this
// is the live proof of the pcblist_n layout: a layout this build misreads
// fails the self-check and reads as unknown, which this test reports.
func TestOwnerOfARealLoopbackConnection(t *testing.T) {
	self := Self()
	if self.UID < 0 && self.SID == "" {
		t.Fatalf("Self() = %+v", self)
	}
	for _, tc := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		t.Run(tc.network, func(t *testing.T) {
			client, server := loopbackPair(t, tc.network, tc.addr)
			p := Owner(context.Background(), client, server)
			if p.Owner != dashauth.OwnerSame || p.Account != self {
				t.Fatalf("Owner = %+v, want this process's account %+v", p, self)
			}
		})
	}
	// A connection that does not exist has no owner.
	_, server := loopbackPair(t, "tcp4", "127.0.0.1:0")
	if p := Owner(context.Background(), netip.MustParseAddrPort("127.0.0.1:1"), server); p.Owner != dashauth.OwnerUnknown || p.Cause == "" {
		t.Fatalf("a connection that does not exist: %+v", p)
	}
	if p := Owner(context.Background(), netip.AddrPort{}, server); p.Owner != dashauth.OwnerUnknown || p.Cause != dashauth.CauseUnreadable {
		t.Fatalf("an unknown client address: %+v", p)
	}
}
