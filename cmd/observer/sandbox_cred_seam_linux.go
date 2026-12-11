//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"net/http"
	"time"
)

// sandbox_cred_seam_linux.go holds the hosted host helper's credential
// hooks. The helper runs only on Linux (terminal_sandbox_hosted_host.go,
// terminal_sandbox_hosted_proxystamp.go), so the hooks live in a Linux file
// (WINFIX4 lint: unused on Windows). nil unless the credentials files are
// compiled (sandbox_cred_hooks_linux.go sets them from init).

// hostedCredSetupHook runs in the hosted host helper before the box is
// created: it mints the run's sentinel (home_relay) or sets up the vendor's
// broker rule (provider_injected), and refuses a custody it cannot serve.
var hostedCredSetupHook func(ctx context.Context, plan hostedPlanFile) error

// hostedCredTeardownHook undoes the setup when the run ends.
var hostedCredTeardownHook func(plan hostedPlanFile)

// hostedCredAdoptHook makes a held run's injection serve its re-adoption:
// the run's record (kept at the hold, with the provider_injected rule) is
// made to last until until, so the box's sentinel is swapped for the key
// again (reattach review, item 3). It does nothing for a run with no
// record.
var hostedCredAdoptHook func(plan hostedPlanFile, until time.Time)

// hostedCredEnvHook puts the run's sentinel in the tool's key variable of
// the box's environment.
var hostedCredEnvHook func(plan hostedPlanFile, env map[string]string)

// hostedCredInBoxKeysHook fills, for an in_box_api_key run, each API-key
// variable the daemon's environment left empty from a key the person
// stored, for the providers the run's tool can use (gap H3). Nil without
// the credentials files; it does nothing while the component is off.
var hostedCredInBoxKeysHook func(plan hostedPlanFile, env map[string]string)

// hostedCredStampHook stamps the run's relay token on a relayed model
// request on the home side (any value the box sent is replaced).
var hostedCredStampHook func(h http.Header, runID string)

// hostedCredIsSentinelHook reports whether a key variable's value is a run
// sentinel (never a real key): the hosted seed approves only a sentinel in
// the tool's "use this API key?" record (FX4 fix round 1, F-P6B-2a). nil
// without the credentials files: nothing is approved.
var hostedCredIsSentinelHook func(v string) bool
