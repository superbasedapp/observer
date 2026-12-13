//go:build !sbo_omit_security && !sbo_omit_security_deps && !sbo_omit_security_scan_osv && (sbo_omit_terminals_sandbox || sbo_omit_isolation || sbo_omit_terminals)

package main

// security_scan_osv_nonet.go stands in for security_scan_osv_net.go in a build
// without the sandbox module, whose download lane the guided osv-scanner install
// uses: there is no download, and the install says so and offers the vendor's ways.

// osvFetch is nil: this build downloads nothing.
var osvFetch osvFetchFunc
