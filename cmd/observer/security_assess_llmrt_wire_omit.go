//go:build sbo_omit_security

package main

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// security_assess_llmrt_wire_omit.go stands in for security_assess_llmrt_wire.go
// in a build without the security module: no seam is wired (the Options field
// stays nil and the module's routes answer component_not_installed).
func dashboardLLMRT(context.Context, config.Config, string, int) *dashapi.LLMRT { return nil }
