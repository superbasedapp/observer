//go:build !sbo_omit_security_scan_scalibr && sbo_omit_security_scan_os

package scalibrfacade

import "github.com/google/osv-scalibr/extractor"

// osSourceName names no OS source package in a build without
// security.scan.os.
func osSourceName(*extractor.Package) string { return "" }
