// Package prowlerget is the managed Prowler install's one egress lane of its
// own (lane id security.cloud.prowler.get in
// tests/invariant/egress_lanes_test.go; ledger SHR-3 and PROWLER-INSTALL-1 in
// docs/security.md): the two pinned files the install needs before pip runs,
// the pip wheel from PyPI's file host (pip itself is not on every machine
// with Python) and, only when this machine's Python cannot run the tested
// Prowler, the pinned standalone CPython archive from its GitHub release.
// Both are checked against the sha256 compiled into internal/prowlerinstall
// before they are used.
//
// What it does, and nothing else:
//
//   - HTTPS only, port 443 only, to an exact host allow-list:
//     files.pythonhosted.org, github.com and the two hosts its release
//     downloads redirect to, release-assets.githubusercontent.com and
//     objects.githubusercontent.com.
//   - A redirect is followed only to a host in the list, over HTTPS, and at
//     most five times.
//   - Every body is capped: a declared length over the cap is refused before
//     a byte is read, a streamed body is cut at the cap plus one byte and
//     refused.
//   - A context timeout bounds the whole transfer; a User-Agent names
//     Observer; no cookie jar; a URL with user info is refused, and any user
//     info (a proxy credential) is redacted from the errors it returns.
//
// Nothing about a project, an account or the person is sent: the URLs name
// the pinned version and the platform. The gate in front of it is the
// caller's (cmd/observer/security_cloud_prowler_install.go): security.cloud
// selected, the person's accept of the install's sentence (the Cloud card's
// Install Prowler or `observer security cloud install-prowler`), never an
// agent (R-165). It is linked only into the cmd layer, never into the
// watcher, proxy, store or hook (tests/invariant/prowlerget_egress_test.go).
package prowlerget
