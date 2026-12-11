//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxroute"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// terminal_sandbox_hosted_gateway_host.go is the helper side of the gateway
// model route (SandHold phase 3): at create it asks the organization whether
// the route is on for this member, judges the route table again with the
// organization's facts, mints the run's key and hands it to the sandbox
// service's create-time credentials, bound to the gateway host, with the
// box's allow list holding that host alone. The key lives in this process's
// memory only until the create call returns: it is never put in an
// environment value, an argv, the run record, the ledger or a log. The key
// is renewed when the box is extended and revoked at the run's end (and on
// any failed create).

// hostedGatewayRun is a run's gateway route once its key is minted. It
// holds the key's id, never the key.
type hostedGatewayRun struct {
	org      hostedGatewayOrg
	closeOrg func()
	keyID    string
	host     string
	baseURL  string
	// placeholder is what the sandbox service put in the box in place of
	// the key (not a secret), set in the agent's key variable.
	placeholder string
	revoked     bool
}

// hostedModelRouteEnv tells the in-box launcher which route its model calls
// take, so it says the gateway route instead of a missing proxy. It changes
// only what is said.
const hostedModelRouteEnv = sandboxModelRouteEnv

// hostedGatewayKeyMargin is how long a run's key outlives the box's stop
// time (seconds), so a call in flight at the stop is not cut by the key
// first.
const hostedGatewayKeyMargin = 5 * 60

// hostedGatewayTTL is the key's first life for a run: the box's first stop
// (a kept-alive box's step, else its timeout) plus the margin, within the
// organization's bounds. It is never the box's whole-life bound: the key is
// renewed each time the box is extended (gatewayRenew), so a box that stops
// early leaves a key that expires soon after it.
func hostedGatewayTTL(plan hostedPlanFile) int64 {
	s := int64(plan.TimeoutMinutes) * 60
	if plan.KeepAliveSeconds > 0 {
		s = min(s, int64(plan.KeepAliveSeconds))
	}
	return min(max(s+hostedGatewayKeyMargin, 300), 24*3600)
}

// gatewayMint asks the organization, judges the route again and mints the
// run's key. It returns the bound credential for the create; the caller
// drops it once the create returns.
func (r *hostedRun) gatewayMint(ctx context.Context) (sandboxremote.BoundCredential, error) {
	gp := r.plan.Gateway
	org, managed, closeOrg, err := hostedGatewayOpen(ctx)
	if err != nil {
		return sandboxremote.BoundCredential{}, hostedPlainFailure("The gateway route could not ask your organization whether it is on (this machine's enrolment could not be read).", "gateway route: open the org client: "+err.Error())
	}
	g := &hostedGatewayRun{org: org, closeOrg: closeOrg}
	r.gw = g
	f := sandboxroute.Facts{
		Asked: sandboxroute.Gateway, NodeManaged: managed && org != nil,
		RowBoundCredentials: r.vendor.BoundCredentials, TierEgress: vocab.Tier(r.plan.Tier) != vocab.TierNone,
		PrivateReach: hostedGatewayPrivateReach(r.vendor.ID, r.plan.Isolation),
		TierWords:    r.plan.Tier, ToolName: gp.ToolName, ToolBaseURLEnv: gp.BaseURLEnv, ToolProvider: gp.Provider,
	}
	if len(hostedPlanInstallChoices(r.plan)) > 0 {
		f.BoxNeedsHosts = "the tool's install"
	}
	var route orgclient.SandboxGatewayRoute
	if f.NodeManaged {
		route, err = org.SandboxGatewayRoute(ctx)
		switch {
		case errors.Is(err, orgclient.ErrSandboxGatewayNotServed):
			f.OrgWhy = "your organization's server does not offer the gateway route for sandboxes"
		case err != nil:
			return sandboxremote.BoundCredential{}, hostedPlainFailure("The gateway route could not ask your organization whether it is on; no box was made.", "gateway route: ask the org: "+err.Error())
		default:
			f.OrgOffersGateway, f.OrgWhy = route.Offered, route.Why
		}
	}
	if f.OrgOffersGateway {
		host, ok := hostedGatewayOrgFacts(ctx, &f, route)
		if !ok {
			return sandboxremote.BoundCredential{}, hostedPlainFailure("Your organization's gateway address could not be read; no box was made.", "gateway route: bad gateway_url")
		}
		g.host = host
	}
	v := sandboxroute.Choose(f)
	if v.Refused {
		why := strings.TrimPrefix(v.GatewayWhy, "gateway: ")
		return sandboxremote.BoundCredential{}, hostedPlainFailure("The gateway route cannot be used for this run: "+why+". No box was made.", "gateway route: "+v.GatewayCode)
	}
	machine := org.ManagedMachineIdentity(ctx)
	if machine == "" {
		machine = "unidentified"
	}
	k, err := org.MintSandboxGatewayKey(ctx, orgclient.SandboxGatewayMint{
		RunID: r.plan.RunID, Machine: machine, Tool: r.plan.Tool, Provider: gp.Provider, TTLSeconds: hostedGatewayTTL(r.plan),
	})
	if err != nil {
		var ref *orgclient.SandboxGatewayRefusal
		if errors.As(err, &ref) {
			return sandboxremote.BoundCredential{}, hostedPlainFailure("Your organization refused this run's gateway key: "+ref.Message+". No box was made.", "gateway route: mint: "+ref.Code)
		}
		return sandboxremote.BoundCredential{}, hostedPlainFailure("This run's gateway key could not be minted; no box was made.", "gateway route: mint: "+err.Error())
	}
	g.keyID = k.KeyID
	g.baseURL = sandboxroute.BaseURL(k.GatewayURL, k.Upstream, gp.Suffix)
	return sandboxremote.BoundCredential{Name: gp.KeyEnv, Value: k.Key, Hosts: []string{g.host}}, nil
}

// gatewayNoteRecord records the route and the key's id on the run record
// (never the key), so a leftover delete can revoke it.
func (r *hostedRun) gatewayNoteRecord() {
	if r.gw == nil || r.gw.keyID == "" {
		return
	}
	if r.rec.Extra == nil {
		r.rec.Extra = map[string]string{}
	}
	r.rec.Extra[hostedRecordModelRoute] = string(sandboxroute.Gateway)
	r.rec.Extra[hostedRecordGatewayKey] = r.gw.keyID
	if r.gw.host != "" {
		r.rec.Extra[hostedRecordGatewayHost] = r.gw.host
	}
}

// boxNetwork is the run's box host list (hostedRunNetwork) with the
// gateway's host as this process knows it: minted here, or read from the
// record of a run it adopted. known is false for a gateway run whose host
// is not known: its box is then not rechecked, since the gateway host it
// reaches would read as a widening.
func (r *hostedRun) boxNetwork() (hosts []string, set, strict, known bool) {
	gatewayRun := r.plan.Gateway != nil || r.rec.Extra[hostedRecordModelRoute] == string(sandboxroute.Gateway)
	host := ""
	switch {
	case r.gw != nil && r.gw.host != "":
		host = r.gw.host
	case gatewayRun:
		host = r.rec.Extra[hostedRecordGatewayHost]
	}
	if gatewayRun && host == "" {
		return nil, false, false, false
	}
	hosts, set, strict = hostedRunNetwork(r.plan, host)
	return hosts, set, strict, true
}

// gatewayTakePlaceholder moves the bound credential's placeholder from the
// vendor's answer (never into the run record).
func (r *hostedRun) gatewayTakePlaceholder(extra map[string]string) {
	for k, v := range extra {
		name, ok := strings.CutPrefix(k, sandboxremote.BoundPlaceholderExtra)
		if !ok {
			continue
		}
		if r.gw != nil && r.plan.Gateway != nil && name == r.plan.Gateway.KeyEnv {
			r.gw.placeholder = v
		}
		delete(extra, k)
	}
}

// gatewayRenew moves the key's expiry to the box's new stop time (counted
// from the run's start). A refusal is said; the box keeps its stop time.
func (r *hostedRun) gatewayRenew(ctx context.Context, expires time.Time) {
	g := r.gw
	if g == nil || g.keyID == "" || g.revoked || g.org == nil {
		return
	}
	ttl := int64(expires.Sub(r.rec.CreatedAt)/time.Second) + hostedGatewayKeyMargin
	ttl = min(max(ttl, 300), 24*3600)
	if _, err := g.org.RenewSandboxGatewayKey(ctx, g.keyID, ttl); err != nil {
		var ref *orgclient.SandboxGatewayRefusal
		if errors.As(err, &ref) {
			r.say("the organization did not extend this run's gateway key: %s", ref.Message)
			return
		}
		r.say("this run's gateway key could not be extended (%v); its model calls stop when the key expires", err)
	}
}

// gatewayAdopt restores a held run's gateway route for the process that
// re-adopts it: the key's id from the run record (never the key) and the
// org client, so the adopter renews the key on each extension and revokes
// it at the run's end. A run that is not a gateway run is left alone; when
// the enrolment cannot be read the key cannot be renewed and is said to
// lapse with the box.
func (r *hostedRun) gatewayAdopt(ctx context.Context) {
	keyID := r.rec.Extra[hostedRecordGatewayKey]
	if r.rec.Extra[hostedRecordModelRoute] != string(sandboxroute.Gateway) || keyID == "" {
		return
	}
	org, _, closeOrg, err := hostedGatewayOpen(ctx)
	if err != nil || org == nil {
		closeOrg()
		r.say("this run's gateway key %s cannot be renewed or revoked from here (this machine's enrolment could not be read); it expires on its own near the box's stop time", keyID)
		return
	}
	r.gw = &hostedGatewayRun{org: org, closeOrg: closeOrg, keyID: keyID, host: r.rec.Extra[hostedRecordGatewayHost]}
}

// gatewayRelease closes the org client and keeps the key (the run is held
// again, or its adopter left the box as it was).
func (r *hostedRun) gatewayRelease() {
	if r.gw != nil && r.gw.closeOrg != nil {
		r.gw.closeOrg()
		r.gw.closeOrg = nil
	}
}

// gatewayEnd revokes the run's key (the run settled, or its create failed)
// and closes the org client. It runs once.
func (r *hostedRun) gatewayEnd(ctx context.Context, reason string) {
	g := r.gw
	if g == nil {
		return
	}
	if g.keyID != "" && !g.revoked && g.org != nil {
		if err := g.org.RevokeSandboxGatewayKey(ctx, g.keyID, reason); err != nil {
			r.say("this run's gateway key could not be revoked now (%v); it expires on its own and the organization revokes it then", err)
		} else {
			g.revoked = true
		}
	}
	if g.closeOrg != nil {
		g.closeOrg()
		g.closeOrg = nil
	}
}

// gatewayAgentEnv points the agent at the gateway: the base-URL variable at
// the gateway's lane, the key variable at the placeholder (never the key),
// and no tier notice about a proxy the route does not use.
func (r *hostedRun) gatewayAgentEnv(env map[string]string) {
	gp, g := r.plan.Gateway, r.gw
	if gp == nil || g == nil {
		return
	}
	env[gp.BaseURLEnv] = g.baseURL
	if g.placeholder != "" {
		env[gp.KeyEnv] = g.placeholder
	} else {
		// The service sets the variable itself; never a value from here.
		delete(env, gp.KeyEnv)
	}
	delete(env, sandbox.EnvEgress)
	env[hostedModelRouteEnv] = string(sandboxroute.Gateway)
}
