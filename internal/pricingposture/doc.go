// Package pricingposture answers, in one place, where this machine's prices come
// from right now and whether that answer has gone stale (lane L-495 part 5).
//
// Every surface that says it reads the same Posture: `observer pricing status`,
// `observer doctor`, `observer guard status`, the re-price card and the
// dashboard's Settings > Pricing card. The caller resolves the facts at its
// boundary (enrolment, the org opt-in, the stored price list and organization
// list, the recorded checks) into an Input of plain values; Describe walks two
// ordered rule tables and returns plain values.
//
// The package is PURE: no database, no network, no clock of its own (the caller
// passes Now). imports_test.go pins it.
package pricingposture
