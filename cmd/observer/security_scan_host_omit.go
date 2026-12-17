//go:build !sbo_omit_security && !sbo_omit_security_deps && (sbo_omit_security_scan_scalibr || sbo_omit_security_scan_os || sbo_omit_security_scan_host)

package main

import (
	"errors"

	"github.com/spf13/cobra"
)

// security_scan_host_omit.go stands in for security_scan_host.go in a build
// without security.scan.host (or without the OS scan it needs): no host is
// read and nothing is claimed about one.

// errHostScanNotInBuild is the answer of `observer security scan host` in
// this build.
var errHostScanNotInBuild = errors.New("security.scan.host is not in this build: host OS packages are not scanned")

func newSecurityScanHostCmd() *cobra.Command {
	return &cobra.Command{Use: "host [folder]", Short: "Not in this build (security.scan.host)", Hidden: true, RunE: func(*cobra.Command, []string) error {
		return errHostScanNotInBuild
	}}
}
