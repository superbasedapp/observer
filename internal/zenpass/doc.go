// Package zenpass is the pure core of OpenCode Zen's two routes through
// Observer (owner decision 2026-12-02: "why should keyless be treated any
// different? let them go through, and be treated as free, or paid depending
// on the situation").
//
// OpenCode Zen's free tier answers only the OpenCode client itself: any hop
// that ends OpenCode's TLS and makes a new request (Observer's proxy lane, a
// plain relay, curl with every header) is refused with 429
// FreeUsageLimitError, measured on 2026-12-02 with OpenCode 2.4.3. So:
//
//   - a launch with a Zen key (Keyed) keeps the proxy's opencode-zen lane:
//     the proxy reads every request, the prompt checks run, and the cost is
//     counted as paid;
//   - a launch without one is passed through unopened: OpenCode's
//     HTTPS_PROXY points at Observer's proxy, which opens a CONNECT tunnel
//     only to the hosts in Hosts, so Zen sees OpenCode's own TLS. Observer
//     records each tunnel to the Zen API host as a free Zen call (the time,
//     how long, the model the launch named when it named one) and cannot see
//     or check the prompt.
//
// This package holds only data and decisions: the tunnel host table (Hosts,
// Allow), OpenCode's own rule for "has a Zen key" (Keyed), the label the
// launcher puts in the proxy user name (Label, ParseProxyAuth) and the hosts
// a host launch keeps direct (NoProxy). It imports no net, os or database
// package (imports_test.go): the tunnel lives in internal/proxy, the file
// reads and the environment in cmd/observer.
package zenpass
