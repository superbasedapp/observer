// Command secattestroot refreshes the trust material internal/secattest
// embeds (security gap closure plan, lane S8). Run it once per release:
//
//	go run ./scripts/secattestroot
//
// It verifies the Sigstore public-good TUF metadata from the root
// sigstore-go embeds (root, timestamp, snapshot, targets), checks
// trusted_root.json against the signed targets list, and writes it to
// internal/secattest/trusted_root.json. It also writes npm's published
// signing keys (registry.npmjs.org/-/npm/v1/keys) to
// internal/secattest/npm_keys.json. The observer binary itself runs no TUF
// client and fetches neither file.
//
// -mirror github reads the same signed metadata from the sigstore/root-signing
// repository instead of the TUF CDN (for a network that does not reach the
// CDN). The signatures are checked the same way either way.
package main
