//go:build !sbo_omit_security && !sbo_omit_security_deps && sbo_omit_security_scan_osv

package main

import (
	"context"
	"errors"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
)

// security_scan_osv_omit.go stands in for security_scan_osv.go in a build
// without security.scan.osv: there is no osv-scanner driver and no install
// offer, and no guided install.

// errOSVNotInBuild is the answer of the osv-scanner verbs in this build.
var errOSVNotInBuild = errors.New("security.scan.osv is not in this build")

func depsOSVDriver(*extrun.Runner, string, map[string]string, map[string]int, string, func(string, string, []depscan.Package)) secscan.Driver {
	return nil
}

func newSecurityScanInstallCmd() *cobra.Command {
	c := &cobra.Command{Use: "install-osv-scanner", Hidden: true, RunE: func(*cobra.Command, []string) error {
		return errOSVNotInBuild
	}}
	// The same --how the full build has, so the guard's row reads this
	// build's line the way cobra does (it only prints here too).
	c.Flags().Bool("how", false, "print the ways to install osv-scanner")
	return c
}

// wireOSVScannerDash sets nothing: there is no osv-scanner to install.
func wireOSVScannerDash(context.Context, *dashapi.ScannerDB, func() bool) {}
