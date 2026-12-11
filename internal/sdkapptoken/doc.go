// Package sdkapptoken is the app token of the AI Apps SDK's local sandbox
// calls (component apps.sandbox, docs/sdk-sandbox.md; ledger rows SDKSBX-1
// and SDKSBX-2 in docs/security.md).
//
// The node's SDK sandbox routes spend a sandbox and send an app's files and
// code off this machine, so "the caller is on loopback" is not enough. A
// PERSON mints a token for ONE app (`observer apps sandbox token mint
// <name>`, or Terminals > Settings > Sandboxes, the App sandbox tokens card on the dashboard) and gives it to
// that app, which sends it as "Authorization: Bearer sbat1_...". An app
// never mints its own token: guard rule R-165 refuses the mint verb and the
// mint route when an AI agent runs them.
//
// What this package owns (tables, no I/O):
//
//   - the token shape: a prefix-tagged 256-bit secret ("sbat1_" and 43
//     base64url characters), shown once at mint. Only its SHA-256 is ever
//     kept; Check compares hashes in constant time;
//   - the app record: one app's name, its scopes (one today: sdk:sandbox),
//     the sandbox profiles a person allowed it, its status and who minted
//     it. The record never holds the token;
//   - the lifecycle table: active -> revoked (a revoked token stays
//     refused; a person mints a new one);
//   - Check, the one decision a route makes: the bearer token's app, or a
//     typed refusal (401 for no or an unknown token, 403 for a revoked app
//     or a scope it was not given), each one plain sentence that never
//     names the token.
//
// Pure: no SQL, HTTP, clock or file reads (imports_test.go). The store seam
// (internal/store/sdksandbox.go) keeps the records node-local; the cmd layer
// passes now and a random source in.
package sdkapptoken
