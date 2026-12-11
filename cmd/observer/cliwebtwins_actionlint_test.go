//go:build !sbo_omit_security && !sbo_omit_security_scan_actionlint

package main

// The cliWebTwins row (cliwebtwins.go) of `security actionlint`, under the
// build tags of security_actionlint.go: an edition that omits
// security.scan.actionlint (the developer one) has no such verb, so the row
// would be stale there.
func init() {
	cliWebTwins["security actionlint"] = cliWebTwin{Page: "pages/codesecurity/ScanDialog.tsx", Route: "POST /api/security/scan"}
}
