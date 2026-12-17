package main

import (
	"net"
	"net/http"
	"net/netip"
)

// request_ends.go holds the dashboard's request-address reading, shared by
// the usage telemetry card (telemetry_dashboard.go) and the CLI twin routes
// (cliparity_routes.go). It lives outside the telemetry files so a build
// without the telemetry component (-tags sbo_omit_telemetry) keeps it.

// telemetryRequestEnds is the request's client and server address, for the
// agent check (the same reading the other consent routes use).
func telemetryRequestEnds(r *http.Request) (client, server netip.AddrPort) {
	client, _ = netip.ParseAddrPort(r.RemoteAddr)
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if tcp, ok := a.(*net.TCPAddr); ok {
			server = tcp.AddrPort()
		} else {
			server, _ = netip.ParseAddrPort(a.String())
		}
	}
	unmap := func(ap netip.AddrPort) netip.AddrPort {
		if !ap.IsValid() {
			return ap
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return unmap(client), unmap(server)
}
