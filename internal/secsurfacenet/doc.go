// Package secsurfacenet is the security.surface egress lane, the only code
// that connects anywhere for the Domains check (security gap closure lane
// C3). It resolves a ticked host once, refuses every address
// secsurface.Refusal refuses (private, loopback, link-local, metadata and
// the rest, with no switch that turns that off), and dials only that one
// checked address, through a dial hook that refuses again at the socket.
// Every connection and request is counted against the host's budget and
// paced at the configured rate; no proxy from the environment, no cookie,
// no credential, a fixed user agent, and no redirect off the ticked host.
//
// nuclei reaches the host only through Proxy: a loopback proxy that ends
// nuclei's TLS itself and sends each request on with the same rules, so the
// limits, the address pin and the host check hold for nuclei exactly as for
// Observer's own checks.
//
// It also fetches the pinned nuclei template release (github.com and
// codeload.github.com only) and checks it by digest before anything is
// kept. Only cmd/observer links this package
// (tests/invariant/security_surface_egress_test.go).
package secsurfacenet
