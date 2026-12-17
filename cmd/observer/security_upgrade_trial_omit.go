//go:build sbo_omit_terminals_sandbox || sbo_omit_isolation || sbo_omit_terminals || sbo_omit_security

package main

import "github.com/marmutapp/superbased-observer/internal/dashapi"

// upgradeTrialsDash is nil in a build without the sandbox or the security
// module: /api/security/upgrade* answers 404.
func upgradeTrialsDash(string, dashapi.SandboxProber) dashapi.UpgradeTrials { return nil }
