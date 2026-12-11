//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/integration"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/sandboxkey"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxroute"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// terminal_sandbox_hosted_gateway.go is the daemon side of the gateway model
// route of a hosted run (SandHold phase 3, docs/sandbox-sandhold-org.md "The
// AI gateway route"): [terminal.sandbox.hosted].model_route = "gateway" asks
// for it, the launch checks every fact it can read without the network
// (sandboxroute.Choose, the one table), and the plan carries the tool's
// grounded base-URL setting and key variable to the helper. The helper asks
// the organization and mints the run's key (terminal_sandbox_hosted_gateway_host.go).
// The route is beta: taken only when asked for, refused with its reason when
// it cannot be honoured, never sent another way.

// hostedGatewayPlan is the plan's gateway route: the tool's facts the
// helper points it with. It holds no key and no gateway address (the
// organization's answer at create gives those).
type hostedGatewayPlan struct {
	// Provider is the one model provider the tool's base-URL setting
	// serves; the org maps it to its gateway upstream.
	Provider string `json:"provider"`
	// BaseURLEnv and Suffix are the tool's registry route: the variable
	// that sets its base URL and the suffix appended to it.
	BaseURLEnv string `json:"base_url_env"`
	Suffix     string `json:"suffix,omitempty"`
	// KeyEnv is the variable the tool reads the provider key from; the
	// sandbox service holds the run's key bound to the gateway host under
	// that name and the box sees a placeholder.
	KeyEnv string `json:"key_env"`
	// ToolName is the tool's display name, for the helper's reasons.
	ToolName string `json:"tool_name,omitempty"`
}

// hostedRouteGatewayAsked reports whether the hosted config asks for the
// gateway route.
func hostedRouteGatewayAsked(model string) bool {
	return sandboxroute.Route(model) == sandboxroute.Gateway
}

// hostedGatewayTool reads the tool's gateway facts from its registry row,
// never its name: the base-URL variable and suffix of its proxy route, and
// the one provider that route serves with that provider's key variable
// (empty when the row does not name exactly one).
func hostedGatewayTool(tool string) (name string, plan hostedGatewayPlan) {
	spec, _ := integration.For(tool)
	name = integration.DisplayName(tool)
	plan.ToolName = name
	if spec.Proxy != nil && spec.Proxy.EnvVar != "" {
		plan.BaseURLEnv, plan.Suffix = spec.Proxy.EnvVar, spec.Proxy.Suffix
	}
	if ids := sandboxkey.InjectableProviders(hostedToolRoute(tool)); len(ids) == 1 {
		if p, ok := sandboxkey.ProviderFor(ids[0]); ok && p.KeyEnv != "" {
			plan.Provider, plan.KeyEnv = p.ID, p.KeyEnv
		}
	}
	return name, plan
}

// hostedGatewayLaunch is what a launch knows before any network call.
type hostedGatewayLaunch struct {
	asked        bool
	fallback     sandboxroute.Route
	boundCreds   bool
	tier         vocab.Tier
	allowList    sandboxroute.Tristate
	privateReach sandboxroute.Tristate
	tool         string
	toolInstalls bool
	boxClone     bool
}

// hostedGatewayStaticFacts are the route table's facts a launch reads
// locally. The organization's facts (managed, offered, the gateway's
// address) are taken as passing here: the helper asks for them at create
// and the same table decides again.
func hostedGatewayStaticFacts(l hostedGatewayLaunch) (sandboxroute.Facts, hostedGatewayPlan) {
	name, gp := hostedGatewayTool(l.tool)
	f := sandboxroute.Facts{
		Fallback: l.fallback, NodeManaged: true, OrgOffersGateway: true,
		RowBoundCredentials: l.boundCreds, TierEgress: l.tier != vocab.TierNone,
		AllowList: l.allowList, PrivateReach: l.privateReach, TierWords: string(l.tier),
		ToolName: name, ToolBaseURLEnv: gp.BaseURLEnv, ToolProvider: gp.Provider,
	}
	if l.asked {
		f.Asked = sandboxroute.Gateway
	}
	switch {
	case l.toolInstalls:
		f.BoxNeedsHosts = "the tool's install"
	case l.boxClone:
		f.BoxNeedsHosts = "the box-side clone"
	}
	return f, gp
}

// hostedFallbackRoute is the route a custody gives when the gateway route
// is not taken.
func hostedFallbackRoute(c vocab.KeyCustody) sandboxroute.Route {
	if c == vocab.CustodyInBoxAPIKey {
		return sandboxroute.Direct
	}
	return sandboxroute.Relay
}

// hostedGatewayAllowList is the row's allow-list fact for an isolation (the
// row's hook; Unknown when the row has none).
func (d *hostedDriver) hostedGatewayAllowList(isolation string) sandboxroute.Tristate {
	if d.reg.allowList == nil {
		return sandboxroute.Unknown
	}
	return d.reg.allowList(d.r.observerDir, isolation)
}

// hostedGatewayPrivateReach is a row's private-address fact for an
// isolation (the row's hook; Unknown when the row has none).
func hostedGatewayPrivateReach(vendorID, isolation string) sandboxroute.Tristate {
	if reg, ok := hostedVendorRegs[vendorID]; ok && reg.privateReach != nil {
		return reg.privateReach(isolation)
	}
	return sandboxroute.Unknown
}

// hostedGatewayRefusal is a launch's refusal of the gateway route: the
// typed custody refusal (the model key cannot reach the agent the way the
// launch asked), in the table's own words.
func hostedGatewayRefusal(v sandboxroute.Verdict) error {
	why := strings.TrimPrefix(v.GatewayWhy, "gateway: ")
	return &dashapi.SandboxStepRefusal{
		Code:      verdictHostedCustody,
		Message:   "This terminal asks for your organization's AI gateway as its model route (model_route = \"gateway\"), and it cannot be used: " + why + ". Nothing was started; remove model_route to use the usual route.",
		Technical: "terminal_sandbox: gateway route: " + v.GatewayCode + ": " + why,
	}
}

// hostedGatewayOrg is what the helper asks the organization.
type hostedGatewayOrg interface {
	SandboxGatewayRoute(ctx context.Context) (orgclient.SandboxGatewayRoute, error)
	MintSandboxGatewayKey(ctx context.Context, req orgclient.SandboxGatewayMint) (orgclient.SandboxGatewayKey, error)
	RenewSandboxGatewayKey(ctx context.Context, keyID string, ttlSeconds int64) (string, error)
	RevokeSandboxGatewayKey(ctx context.Context, keyID, reason string) error
	ManagedMachineIdentity(ctx context.Context) string
}

// hostedGatewayOpen opens the node's org client (nil org when this machine
// is not enrolled) and whether the machine is managed (a variable for
// tests).
var hostedGatewayOpen = func(ctx context.Context) (hostedGatewayOrg, bool, func(), error) {
	cfg, database, closeDB, err := loadConfigAndDB(ctx, daemonConfigPath())
	if err != nil {
		return nil, false, func() {}, err
	}
	st := store.New(database)
	enr, err := st.LoadEnrolment(ctx)
	if err != nil || enr == nil {
		closeDB()
		return nil, false, func() {}, err
	}
	managed, err := orgclient.NodeManagedFor(ctx, st, enr)
	if err != nil {
		closeDB()
		return nil, false, func() {}, err
	}
	bs := orgclient.OpenBearerStore(cfg.OrgClient.KeychainID, filepath.Dir(cfg.Observer.DBPath), slog.Default())
	return orgclient.New(cfg.OrgClient, st, bs, version, nil, nil), managed, closeDB, nil
}

// The run record's keys for the gateway route (never a key). The gateway's
// host is recorded so a process that adopts the run rechecks the box
// against the same host list the create asked for (hostedRunNetwork).
const (
	hostedRecordModelRoute  = "model_route"
	hostedRecordGatewayKey  = "gateway_key_id"
	hostedRecordGatewayHost = "gateway_host"
)

// hostedRunNetwork is the one host list of a run's box, used for the
// create and, for a record that does not hold the list the create asked
// for (hostedRecordBoxHosts), every recheck at a keep-alive extension: the
// plan's list (set on the internet tier only, hostedBoxPolicy), and on the
// gateway model route the gateway's host added to it and the network asked
// strictly. A gateway run with no list in force reaches the gateway host
// alone; one with a list reaches the list and the gateway host, and the
// run's key is bound to the gateway host only. set is false when the box
// asks for no list (the tier's own network applies).
func hostedRunNetwork(plan hostedPlanFile, gatewayHost string) (hosts []string, set, strict bool) {
	hosts, set, strict = slices.Clone(plan.AllowHosts), plan.AllowHostsSet, plan.StrictNetwork
	if gatewayHost == "" {
		return hosts, set, strict
	}
	if !set {
		hosts = nil
	}
	if !slices.Contains(hosts, gatewayHost) {
		hosts = append(hosts, gatewayHost)
	}
	return hosts, true, true
}

// hostedGatewayRevokeLeftover revokes a deleted leftover's gateway key
// (its record names the key's id, never the key). It says what it did; a
// failure is said, and the organization's sweep revokes the key at its
// expiry anyway.
func hostedGatewayRevokeLeftover(ctx context.Context, rec sandboxremote.Record, out io.Writer) {
	keyID := rec.Extra[hostedRecordGatewayKey]
	if keyID == "" {
		return
	}
	org, _, closeOrg, err := hostedGatewayOpen(ctx)
	defer closeOrg()
	if err == nil && org != nil {
		err = org.RevokeSandboxGatewayKey(ctx, keyID, "node_requested")
	}
	switch {
	case err != nil:
		fmt.Fprintf(out, "run %s: its gateway key %s could not be revoked now (%v); it expires on its own and your organization revokes it then\n", rec.RunID, keyID, err)
	case org == nil:
		fmt.Fprintf(out, "run %s: its gateway key %s was not revoked (this machine is no longer enrolled); it expires on its own\n", rec.RunID, keyID)
	default:
		fmt.Fprintf(out, "run %s: its gateway key %s was revoked\n", rec.RunID, keyID)
	}
}

// hostedRouteView is a hosted row's model route for a tool, for the CLI and
// the dashboard.
type hostedRouteView struct {
	Tool        string `json:"tool"`
	Asked       string `json:"asked"`
	Route       string `json:"route,omitempty"`
	Refused     bool   `json:"refused,omitempty"`
	GatewayCode string `json:"gateway_code"`
	GatewayWhy  string `json:"gateway_why"`
	// OrgChecked: the organization was asked (the CLI with --ask-org); else
	// its facts are read when a run starts, and only the local facts were
	// judged here.
	OrgChecked bool `json:"org_checked"`
}

// hostedGatewayResolve resolves the gateway's host name (a variable for
// tests). An address literal is returned as is.
var hostedGatewayResolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(rctx, "ip", host)
}

// hostedGatewayOrgFacts puts the organization's route answer into the
// route table's facts: the gateway's host, the addresses it resolves to
// here and the ranges the organization says its sandbox node admitted. It
// returns the host; false when the gateway address cannot be read. The
// helper at create and `hosted route --ask-org` both use it, so the two
// judge the same facts.
func hostedGatewayOrgFacts(ctx context.Context, f *sandboxroute.Facts, route orgclient.SandboxGatewayRoute) (string, bool) {
	u, err := url.Parse(route.GatewayURL)
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	host := u.Hostname()
	f.GatewayHost = host
	if addrs, rerr := hostedGatewayResolve(ctx, host); rerr == nil {
		f.GatewayAddrs = addrs
	}
	for _, c := range route.AdmittedCIDRs {
		if p, perr := netip.ParsePrefix(c); perr == nil {
			f.AdmittedCIDRs = append(f.AdmittedCIDRs, p)
		}
	}
	return host, true
}

// hostedRouteFor judges the route table for a row and a tool from this
// machine's config and, when askOrg, the organization's answer (no box, no
// key: the org's route answer only).
func hostedRouteFor(ctx context.Context, cfg config.TerminalSandboxConfig, observerDir string, v sandboxremote.Vendor, tool string, askOrg bool) hostedRouteView {
	custody := vocab.KeyCustody(cfg.Hosted.KeyCustody)
	if c, ok := cfg.Hosted.KeyCustodyByTool[tool]; ok && c != "" {
		custody = vocab.KeyCustody(c)
	}
	tier := vocab.Tier(cfg.Egress)
	if tier == "" {
		tier = vocab.TierInternet
	}
	allow := sandboxroute.Unknown
	if reg, ok := hostedVendorRegs[v.ID]; ok && reg.allowList != nil {
		allow = reg.allowList(observerDir, cfg.MinIsolation)
	}
	// The tool's first-start install needs hosts other than the gateway,
	// the same check a launch makes (the box-side clone is a launch's own
	// source choice and is checked when a run starts).
	install := hostedToolPlan(tool, hostedVendorConfig(cfg.Hosted, v.ID).Template, tier, v).Choices
	f, _ := hostedGatewayStaticFacts(hostedGatewayLaunch{
		asked: hostedRouteGatewayAsked(cfg.Hosted.ModelRoute), fallback: hostedFallbackRoute(custody),
		boundCreds: v.BoundCredentials, tier: tier, allowList: allow,
		privateReach: hostedGatewayPrivateReach(v.ID, cfg.MinIsolation), tool: tool,
		toolInstalls: len(install) > 0,
	})
	view := hostedRouteView{Tool: tool, Asked: cfg.Hosted.ModelRoute}
	if askOrg {
		view.OrgChecked = true
		org, managed, closeOrg, err := hostedGatewayOpen(ctx)
		defer closeOrg()
		f.NodeManaged = err == nil && org != nil && managed
		f.OrgOffersGateway = false
		if f.NodeManaged {
			route, rerr := org.SandboxGatewayRoute(ctx)
			switch {
			case rerr == nil:
				f.OrgOffersGateway, f.OrgWhy = route.Offered, route.Why
				if f.OrgOffersGateway {
					// The private-address check a create makes: the
					// gateway's addresses against the admitted ranges.
					if _, ok := hostedGatewayOrgFacts(ctx, &f, route); !ok {
						f.OrgOffersGateway = false
						f.OrgWhy = "your organization's gateway address could not be read"
					}
				}
			default:
				f.OrgWhy = "your organization could not be asked (" + rerr.Error() + ")"
			}
		}
	}
	verdict := sandboxroute.Choose(f)
	view.Route, view.Refused = string(verdict.Route), verdict.Refused
	view.GatewayCode, view.GatewayWhy = verdict.GatewayCode, verdict.GatewayWhy
	return view
}

// renderHostedRoute writes a route view in plain words.
func renderHostedRoute(out io.Writer, v hostedRouteView) {
	asked := v.Asked
	if asked == "" {
		asked = "(none: the key custody's route)"
	}
	fmt.Fprintf(out, "model route for %s: asked %s\n", v.Tool, asked)
	if v.Refused {
		fmt.Fprintf(out, "  refused: a launch would not start (%s)\n", v.GatewayWhy)
	} else {
		fmt.Fprintf(out, "  route: %s\n", v.Route)
		fmt.Fprintf(out, "  %s\n", v.GatewayWhy)
	}
	if !v.OrgChecked {
		fmt.Fprintln(out, "  (your organization's answer was not asked; pass --ask-org, or it is read when a run starts)")
	}
}
