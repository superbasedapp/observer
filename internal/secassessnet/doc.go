// Package secassessnet is the ONLY package of the security assessments module
// that dials (lane W3-SECASSESS-LLMRT, requirement R5, ledger SECASSESS-12). The
// LLM red team sends a fixed pack of attacks to one of the developer's own AI
// apps; every one of those requests leaves through Sender.Send, so the rules
// that keep the module to the developer's own app live in one place:
//
//   - the target is the validated form internal/secassess produced (scheme,
//     host, path prefix, address class); nothing here widens it;
//   - the address class is checked on EVERY dial (Dialer): a name is resolved,
//     every answer must pass the class rule, and the checked address (never the
//     name again) is what is dialed, so a name that rebinds between two
//     requests, or a redirect-by-DNS to the cloud metadata address, is refused;
//   - the connected peer is checked once more through net.Dialer.Control on the
//     production path;
//   - redirects are never followed, the environment's proxy settings are never
//     read, no cookie is kept, HTTP/2 is off, one connection is in use at a time,
//     every request has a connect and a total timeout, and an answer over the cap
//     is an error and never a truncated judgement;
//   - an app key is read from the environment variable the target names at send
//     time, put in one Authorization header and nowhere else: it is never cached,
//     never returned, never part of an error, and nothing in this package logs.
//
// Errors and results use the closed words of internal/secassess (Send*) only.
// No error text carries a header, a body, a URL, an address or a key name.
//
// This package imports no other internal package except internal/secassess (for
// the shared record types and the failure words). imports_test.go pins that, and
// tests/invariant/secassess_llmrt_egress_test.go pins that the always-on daemon
// packages (watcher, proxy, store, hook) never link it and that only the
// observer command imports it. The egress lane row is security.assess.llmrt in
// tests/invariant/egress_lanes_test.go.
//
// Tests never touch a network: the Dialer is injected and the tests serve
// requests over in-memory pipes.
package secassessnet
