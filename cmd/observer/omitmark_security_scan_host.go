//go:build sbo_omit_security_scan_host || sbo_omit_security_scan_os || sbo_omit_security_scan_scalibr || sbo_omit_security

package main

import "github.com/marmutapp/superbased-observer/internal/components"

// The build reports security.scan.host as compiled out (L1) wherever its own omit tag or one
// that removes what it needs (security.scan.os, the SCALIBR facade, the security module)
// removes it, like every other L1 component's omit file.
func init() { components.MarkOmitted("security.scan.host") }
