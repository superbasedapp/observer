// Package providerfacts holds the facts the setup assistant's sub-processor
// disclosure names for each platform provider preset: the company, the API
// and where the company is based, and each provider's disclosure version.
// It also names the company behind each hosted AI gateway upstream host that
// no preset covers (HostFactFor), for the gateway's data-flow notice.
//
// assistantsetup owns it and builds the member-facing disclosure from it
// (DisclosureFor). It is a separate pure package (no SQL, no network) so the
// cloud staff console can show the same facts in its provider warning
// (operator ruling 2026-12-01) without linking the org server's HTTP code,
// which the hosted service's egress lanes forbid
// (tests/invariant/cloud_server_egress_lanes_test.go).
//
// It is a top-level package, not under the org server's
// assistantsetup, because the cloud server ships in the public tree and
// internal/orgserver is private-only (scripts/release.sh PRIVATE_ONLY_PATHS):
// an import of a package under internal/orgserver drops the importing file
// from the public tree, and the cloud server's staff console then does not
// compile there.
package providerfacts
