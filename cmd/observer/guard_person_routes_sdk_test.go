//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// The SDK app sandbox's dashboard writes (mint, revoke, consent) refuse an
// AI agent's request in dashGate (agentRefused) once the facility is on; the
// probe builds the facility on, with no background loop started.
func init() {
	personOnlyProbes = append(personOnlyProbes, personOnlyProbe{"SDK app sandbox (dashGate, agentRefused)", func(t *testing.T, cfg string) []dashapi.ExtraRoute {
		s := newSDKSandbox(cfg, t.TempDir(), hostedCaller(agentRouteCaller))
		s.load = func() (config.Config, bool) { return config.Default(), true }
		return s.appRoutes()
	}})
	for _, p := range []string{"POST /api/sdk/apps/mint", "POST /api/sdk/apps/{id}/revoke", "POST /api/sdk/apps/{id}/consent"} {
		personOnlyExpected[p] = true
	}
}
