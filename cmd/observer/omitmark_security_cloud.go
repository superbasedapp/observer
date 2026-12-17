//go:build sbo_omit_security_cloud || sbo_omit_security

package main

import "github.com/marmutapp/superbased-observer/internal/components"

// The build reports security.cloud as compiled out (L1) wherever its own
// omit tag or the security module's removes it.
func init() { components.MarkOmitted("security.cloud") }
