// Package hashchain holds the neutral primitives of an append-only,
// per-organization hash chain: a length-prefixed canonical encoding, the
// genesis hash, the link hash, a verifier that reports the first break, and
// Ed25519-signed anchors (checkpoints of a chain position).
//
// It knows no record shape. A caller encodes its own row with an Encoder
// under its own domain string (so two chains can never produce the same
// bytes), links each encoding to the previous row's hash, and stores the
// result. The AI gateway's gw_audit chain (internal/aigateway/gwstore) is the
// first user; internal/mcpgw/audit keeps its own copy of the same primitives
// until it moves onto this package (lane W2-MCPARGS), which is why both link
// orders are offered.
//
// The package is pure: no database/sql, net/http, fsnotify or os, and no
// other package of this module (imports_test.go pins it).
package hashchain
