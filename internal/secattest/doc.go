// Package secattest verifies the build provenance npm and PyPI publish for
// a package version (security gap closure plan, lane S8): the Sigstore
// bundle's certificate chain to Fulcio, its transparency log inclusion,
// the time it was signed, and that it covers the exact artifact digest the
// registry lists (the npm tarball's SHA-512, the PyPI file's SHA-256). For
// npm it also checks the second signature, the registry's publish record,
// against npm's own published key.
//
// It is the verification core of component `security.deps` and does no
// I/O: no network, no files, no clock of its own beyond what sigstore-go
// reads. The bundles reach it as bytes from internal/secfeed/online, which
// fetches them from registry.npmjs.org and pypi.org (hosts that lane
// already allows). The trust root is embedded (trusted_root.json, the
// Sigstore public-good root, and npm_keys.json, npm's published signing
// keys), refreshed each release by `go run ./scripts/secattestroot`; there
// is no TUF client and no new network host.
//
// A bundle that names a log, certificate authority or key the embedded
// root does not know reads unknown, never mismatch: a newer release of the
// Sigstore root or of npm's keys is not evidence of tampering.
package secattest
