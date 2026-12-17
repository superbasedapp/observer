// Package secassessapinet is the ONLY package that dials for the API access
// tests of the security assessments module (lane A5 of the security gap closure
// plan, ledger row SECASSESS-API-1; the lane row is security.assess.apitest in
// tests/invariant/egress_lanes_test.go). An API access test sends plain HTTP
// requests to the developer's own app on this machine and nowhere else; every
// one of them leaves through Sender.Send, so the rules that keep the test to this
// machine live in one place:
//
//   - the target is a validated secassessapi.Base (http, a loopback host, a
//     port). The host is resolved once, every address it names must be loopback
//     (127.0.0.0/8 or ::1), and the connection goes to that checked address
//     through a net.Dialer.Control hook that refuses anything else, so a name
//     that is moved after the check cannot lead off the machine;
//   - redirects are never followed, the environment's proxy settings are never
//     read, no cookie is kept, HTTP/2 and compression are off, and every request
//     has a timeout and a body cap from the settings;
//   - a request path must be origin-relative and stay on the validated origin;
//   - the account's token is looked up by slot at send time (the lookup is
//     injected), put in ONE header of ONE request and nowhere else. The request
//     headers the answer reports carry the credential's value hidden, and the
//     literal token (raw, JSON-escaped or URL-escaped) of every account the
//     lookup knows is replaced with [hidden] wherever it turns up in a response
//     header or body, so a server that echoes the token back cannot put it in
//     a record. The token is never cached, returned, logged or part of an error.
//
// Failures use the closed words of internal/secassessapi (Fail*) only. No error
// text carries a header, a body, a URL or a token.
//
// This package imports internal/secassess and internal/secassessapi only.
// imports_test.go pins that, and tests/invariant/secassess_apitest_egress_test.go
// pins that the always-on daemon packages (watcher, proxy, store, hook) never
// link it and that only the observer command imports it.
package secassessapinet
