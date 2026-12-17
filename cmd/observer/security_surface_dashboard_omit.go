//go:build sbo_omit_security || sbo_omit_security_surface || sbo_omit_security_dast

package main

import "github.com/marmutapp/superbased-observer/internal/dashapi"

// securitySurfaceDash is nil when security.surface is not in the build: the
// dashboard answers the Domains routes with its compiled-out refusal.
func securitySurfaceDash(string) *dashapi.SecuritySurface { return nil }
