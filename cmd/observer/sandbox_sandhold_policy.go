//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// sandbox_sandhold_policy.go is the SandHold row's box policy for one
// launch (IP-5, SandHold phase 3): the hosts a box may reach, from the
// sandbox's own [terminal.sandbox].egress_allow_hosts and the org's
// hosted_sandhold.network_allow (never more than either), strict network,
// the org's isolation floor, and the org connection rules. The wire client
// asks for the list at create, reads back what the box got and deletes a
// box that got more (sandhold.Box.Create). Local facts only.

// sandholdOrgFloorFrom names the org's floor in a refusal.
const sandholdOrgFloorFrom = "your organization's SandHold floor (hosted_sandhold.min_isolation)"

// sandholdPolicyFacts are the facts one launch's policy is decided from.
type sandholdPolicyFacts struct {
	local  []string
	pub    config.TerminalSandboxSandHoldPublished
	conn   *sandhold.Connection
	source string
	tier   vocab.Tier
}

// sandholdPolicyRules refuse a launch, walked top-down; the first row that
// matches answers with its refusal.
var sandholdPolicyRules = []struct {
	name   string
	refuse func(f sandholdPolicyFacts) string
}{
	{"org connection required", func(f sandholdPolicyFacts) string {
		if !f.pub.Offered || !f.pub.RequireOrgConnection || f.source == sandboxremote.SourceMinted {
			return ""
		}
		if f.source == sandboxremote.SourceEnv {
			return "your organization requires the org connection for SandHold, and " + sandhold.EnvKey + " is set; unset it and run: observer sandbox connect --org"
		}
		return "your organization requires the org connection for SandHold; run: observer sandbox connect --org"
	}},
	// An org connection goes only to the node the organization publishes,
	// when it publishes one: a connection to another node (made before the
	// node changed, or typed when none was published) is refused, required
	// or not. With require_org_connection, the row above refuses every
	// other source, so a required connection is always to this node.
	{"org node changed", func(f sandholdPolicyFacts) string {
		if !f.pub.Offered || !f.conn.ViaOrg() || f.conn.URL == f.pub.NodeURL {
			return ""
		}
		return "your organization's SandHold node is " + f.pub.NodeURL + ", and this machine's org connection is to " + f.conn.URL + "; connect again: observer sandbox connect --org"
	}},
	// An empty host list in force on the internet tier: SandHold reads an
	// empty allow list as no list at all (the node's default), so it can
	// never mean "reach nothing". The none tier is the way to ask that.
	{"empty host list", func(f sandholdPolicyFacts) string {
		if f.tier != vocab.TierInternet {
			return ""
		}
		hosts, set := sandholdNarrowed(f)
		if !set || len(hosts) > 0 {
			return ""
		}
		if f.pub.Offered && f.pub.NetworkAllowSet && len(f.pub.NetworkAllow) == 0 {
			return "your organization allows SandHold boxes no hosts, so the internet tier cannot be used; choose the none network tier for this launch"
		}
		return "none of the hosts in [terminal.sandbox].egress_allow_hosts is in your organization's SandHold host list, so a box could reach no host; choose the none network tier, or ask your org admin to add the hosts"
	}},
}

// sandholdNarrowed is the host list in force: the local list narrowed by
// the organization's (sandhold.NarrowHosts); set false when neither has
// one.
func sandholdNarrowed(f sandholdPolicyFacts) ([]string, bool) {
	return sandhold.NarrowHosts(f.local, f.pub.NetworkAllow, len(f.local) > 0, f.pub.Offered && f.pub.NetworkAllowSet)
}

// sandholdBoxPolicy is the row's hostedVendorReg.boxPolicy.
func sandholdBoxPolicy(r *sandboxRuntime, tier vocab.Tier) (hostedBoxPolicy, error) {
	conn, _ := sandholdLoadConnection(r.observerDir)
	return sandholdPolicyFor(sandholdPolicyFacts{
		local: r.cfg.EgressAllowHosts, pub: r.cfg.SandHold.Published,
		conn: conn, source: sandholdHostedCredentialSource(r.observerDir), tier: tier,
	})
}

// sandholdPolicyFor decides one launch's policy. Pure.
func sandholdPolicyFor(f sandholdPolicyFacts) (hostedBoxPolicy, error) {
	for _, rule := range sandholdPolicyRules {
		if why := rule.refuse(f); why != "" {
			return hostedBoxPolicy{}, errors.New(why)
		}
	}
	for _, h := range f.local {
		// The local list is a set of names, matched without case (NarrowHosts
		// lowercases it), so a mixed-case entry is the same host.
		if !sandhold.ValidHostEntry(strings.ToLower(h)) {
			return hostedBoxPolicy{}, fmt.Errorf("[terminal.sandbox].egress_allow_hosts entry %q cannot be asked of a SandHold node", h)
		}
	}
	var pol hostedBoxPolicy
	pol.AllowHosts, pol.AllowHostsSet = sandholdNarrowed(f)
	if f.pub.Offered {
		pol.StrictNetwork = f.pub.NetworkStrict
		if f.pub.MinIsolation != "" {
			pol.MinIsolation, pol.FloorFrom = f.pub.MinIsolation, sandholdOrgFloorFrom
		}
	}
	return pol, nil
}
