//go:build sbo_omit_apps_sandbox || sbo_omit_terminals_sandbox || sbo_omit_isolation || sbo_omit_terminals

package main

import (
	"context"
	"net/netip"
	"time"

	"github.com/marmutapp/superbased-observer/internal/components"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// The build reports apps.sandbox as compiled out (L1) wherever its own omit
// tag or an ancestor's removes it: the SDK sandbox routes and the `observer
// apps sandbox` verbs are absent, and internal/sdksandbox and
// internal/sdkapptoken are not linked. An SDK call then reads the daemon's
// plain 404 as "this node does not offer sandboxes".
func init() { components.MarkOmitted("apps.sandbox") }

// sdkSandboxRoutes is absent with the component: an SDK call reads the
// plain 404 as "this node does not offer sandboxes".
func sdkSandboxRoutes(context.Context, string, func(context.Context, netip.AddrPort, netip.AddrPort) (string, string)) []dashapi.ExtraRoute {
	return nil
}

// runSDKSandboxStops has no facility to stop without the component.
func runSDKSandboxStops() {}

// setSDKSandboxStopClock has no facility to bound without the component.
func setSDKSandboxStopClock(func() time.Duration) {}
