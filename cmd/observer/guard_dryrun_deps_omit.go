//go:build sbo_omit_security || sbo_omit_security_deps

package main

import (
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/guardtest"
)

// guardTestExtras: no install gate in this build, so a dry run adds
// nothing to the configured guard.
func guardTestExtras(string, config.SecurityConfig) guardtest.Extras { return guardtest.Extras{} }
