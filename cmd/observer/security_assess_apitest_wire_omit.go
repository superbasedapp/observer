//go:build sbo_omit_security

package main

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// security_assess_apitest_wire_omit.go stands in for security_assess_apitest_wire.go
// in a build without the security module: no seam is wired (the Options field
// stays nil and the module's routes answer component_not_installed).
func dashboardAPITest(context.Context, config.Config, int) *dashapi.APITest { return nil }
