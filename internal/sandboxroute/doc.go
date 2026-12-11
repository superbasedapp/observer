// Package sandboxroute is the pure model-route table of a hosted sandbox run
// (SandHold phase 3, docs/plans/sandhold-gateway-route-design-2026-12-07.md):
// how the agent in a hosted box reaches its model.
//
//   - relay: model calls travel back over the capture relay to this
//     machine's proxy (custody home_relay);
//   - direct: the box calls the vendor with a key it holds (an in-box
//     custody);
//   - gateway: the box calls the organization's AI gateway with a key minted
//     for this one member and this one run, held by the sandbox service as a
//     host-bound credential the box sees only as a placeholder.
//
// Choose walks one ordered table (Rows) over capability facts, never a
// backend or tool name (CLAUDE.md rules 3 and 5). It answers the route and,
// for a gateway route not taken, why, in words a person reads in the CLI,
// the consent screen and the dashboard.
//
// The package also owns two small value rules the route needs on both
// sides: the placeholder shapes a sandbox service puts in a box in place of
// a bound credential (LostBoxCredential, read by the gateway to answer a
// credential the service lost with a clear message), and the gateway base
// URL a tool is pointed at (BaseURL).
//
// The package is pure: standard library only (net/netip for addresses), no
// database/sql, net, net/http, os, os/exec or fsnotify (imports_test.go).
package sandboxroute
