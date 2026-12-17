// Package dashauth is the pure core of the node dashboard's write check on
// loopback (security ledger PSA-1, review item H1 of
// docs/audits/platform-surface-area-review-2026-12-14.md).
//
// The loopback dashboard serves one person: the account the daemon runs
// as. Its write routes (a config save, POST /api/terminal/launch, an update
// apply) used to answer any local process, including one another account
// on a shared host ran. The check this package decides has two halves:
//
//   - The owner rule, always on: a write whose client socket belongs to
//     another account is refused, whether or not an Observer box is live.
//     internal/peerproc reads the socket's owner (a uid on Linux and macOS,
//     a SID on Windows); Classify compares it with the daemon's own. When
//     the owner cannot be read, the per-platform table (UnknownRule)
//     decides between refusing and admitting, one row per platform and
//     cause.
//   - The client token, opt-in ([dashboard].require_client_token, default
//     off): a write from a non-browser client must also carry the
//     per-install token in HeaderName, compared in constant time. A browser
//     request (one with an Origin or Referer header) is exempt, as the
//     brief for the token set it, so the dashboard page keeps working.
//
// Decide walks the ordered table, first deciding row wins, one test case
// per row. The package holds only data and decisions: it imports no
// net/http, os, database/sql or fsnotify (imports_test.go). The token file
// lives in cmd/observer, the lookup in internal/peerproc, the guard in
// internal/intelligence/dashboard.
package dashauth
