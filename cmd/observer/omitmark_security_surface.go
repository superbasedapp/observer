//go:build sbo_omit_security_surface || sbo_omit_security || sbo_omit_security_dast

package main

import "github.com/marmutapp/superbased-observer/internal/components"

// The build reports security.surface as compiled out (L1) wherever its own
// omit tag or the security module's removes it.
func init() { components.MarkOmitted("security.surface") }
