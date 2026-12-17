// Package secsurface is the pure core of the Domains check (component
// security.surface, security gap closure lane C3): an outside look at web
// hosts the person has proved they own.
//
// It holds the rules, never a socket: what a domain name may be (a public
// suffix is refused), how ownership is proved (a DNS TXT record at
// _superbased-verify.<domain> or the file /.well-known/superbased-verify.txt,
// checked again before every run), which addresses are never connected to
// (private, loopback, link-local, metadata and the other non-public ranges,
// with no switch that turns the refusal off), which names point at someone
// else's service (listed, not checked), the per-host limits, the TLS and DNS
// checks, the nuclei template selection for the two ticks, and the run
// itself over an injected network (Net). The only dialer is
// internal/secsurfacenet.
//
// A run's findings are a domain subject's (secsubject.KindDomain), category
// misconfiguration, located at host:port/path. A page body is never kept:
// evidence states facts (a status, a header name, a date).
package secsurface
