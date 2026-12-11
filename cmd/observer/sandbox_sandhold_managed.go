//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"strings"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// sandbox_sandhold_managed.go composes the managed sandbox body's
// hosted_sandhold field (SandHold phase 3) onto the effective config. It
// lives beside the composition table, not in the SandHold row, so a build
// without the row still composes (and ignores) the field. Every value only
// narrows: the published node is data, the floor and host list are read at
// launch (sandholdBoxPolicy), and the two lifetimes are lowered here.

func init() {
	// The body is closed: the server serves hosted_sandhold only to a node
	// that names this capability.
	orgclient.AdvertiseManagedPullCapability("sandbox", orgcontract.SandboxCapabilityHostedSandHold)
}

// sandboxManagedComposeSandHold composes hosted_sandhold.
func sandboxManagedComposeSandHold(dst *config.TerminalSandboxConfig, p orgcontract.SandboxManagedPolicyV1, _ sandboxManagedEnv) (bool, string) {
	h := p.HostedSandHold
	if h == nil {
		return false, ""
	}
	pub := config.TerminalSandboxSandHoldPublished{
		Offered: true, NodeURL: strings.TrimSuffix(h.NodeURL, "/"), Issuer: strings.TrimSuffix(h.Issuer, "/"),
		MinIsolation: h.MinIsolation, NetworkStrict: h.NetworkStrict, RequireOrgConnection: h.RequireOrgConnection,
	}
	if h.NetworkAllow != nil {
		pub.NetworkAllow, pub.NetworkAllowSet = append([]string{}, *h.NetworkAllow...), true
	}
	dst.SandHold.Published = pub
	if c := h.MaxLifetimeSeconds; c > 0 && dst.SandHold.EffectiveMaxLifetimeSeconds() > c {
		dst.SandHold.MaxLifetimeSeconds = c
	}
	if c := h.MaxLifetimeSeconds; c > 0 && dst.SandHold.EffectiveTimeoutSeconds() > c {
		dst.SandHold.TimeoutSeconds = c
	}
	if c := h.MaxTimeoutSeconds; c > 0 && dst.SandHold.EffectiveTimeoutSeconds() > c {
		dst.SandHold.TimeoutSeconds = c
	}
	return true, ""
}
