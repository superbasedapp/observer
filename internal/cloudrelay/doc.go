// Package cloudrelay is the PURE core of the sealed cloud-session relay (lane
// CCP-C, plan of record docs/plans/cloud-agents/claude-code-cloud-plugin-plan-2026-11-29.md
// section 6, operator ruling CCP-Q3 / L-432; docs/cloud-sessions.md
// "Individual delivery through the sealed relay").
//
// An INDIVIDUAL's Claude Code cloud session cannot reach their laptop node, so
// the superbased Claude Code plugin's flush seals each batch in the cloud VM to
// the node's X25519 public key and hands the ciphertext to a hosted relay on
// superbased.app. The relay stores only ciphertext it cannot read, until the
// node pulls it, opens it and lands it through the ordinary cloud-session
// ingest seams; then the relay deletes it (or at the retention limit).
//
// This package owns the rules every side shares, and nothing else:
//
//   - the seal: key generation (node), Seal (VM), Open (node), the binary
//     frame the relay validates without being able to read (seal.go). The
//     construction is the repo's existing internal/sealbox scheme V1 (X25519
//     ECDH with an ephemeral sender key, HKDF-SHA256, AES-256-GCM, stdlib
//     only, no CGO), with this package's own domain-separated additional data
//     binding the frame header, so one reviewed construction serves both the
//     break-glass leases and the relay;
//   - the relay put token grammar (token.go);
//   - the size, rate, count and retention limits (limits.go);
//   - the consent text version and the pull-lane gate table (consent.go);
//   - the VM environment variable names (env.go).
//
// Pure: no SQL, no HTTP, no fsnotify, no os/exec (pinned by imports_test.go).
// The hosted receiver (internal/cloudserver/api relay.go + store relay.go),
// the VM shipper (internal/cloudrelayship) and the node pull lane
// (internal/cloudclient relay.go through internal/cloudgateway, orchestrated by
// internal/cloudrelaysvc) all call in with plain values.
package cloudrelay
