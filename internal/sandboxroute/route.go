package sandboxroute

import (
	"fmt"
	"net/netip"
	"strings"
)

// Route is how a hosted run's agent reaches its model.
type Route string

// The closed Route vocabulary.
const (
	// Relay: model calls travel over the capture relay to this machine's
	// proxy (custody home_relay); the machine must stay up.
	Relay Route = "relay"
	// Direct: the box calls the vendor with a key it holds.
	Direct Route = "direct"
	// Gateway: the box calls the organization's AI gateway with a per-run
	// key the sandbox service holds bound to the gateway host.
	Gateway Route = "gateway"
)

// Valid reports whether r is in the closed vocabulary.
func (r Route) Valid() bool {
	switch r {
	case Relay, Direct, Gateway:
		return true
	}
	return false
}

// Routes lists the vocabulary in display order.
func Routes() []Route { return []Route{Relay, Direct, Gateway} }

// Tristate is a fact that may be unknown.
type Tristate int

// The Tristate values. The zero value is Unknown.
const (
	Unknown Tristate = iota
	Yes
	No
)

// Facts are the capability facts the table reads. The caller resolves
// them at its boundary (the org server's answer, the row's capability, the
// node's targets, the tool's registry row, the resolver); none is a name.
type Facts struct {
	// Asked is the route the person chose: "" lets the table choose. While
	// the gateway route is beta it is taken only when asked for.
	Asked Route
	// Fallback is the route today's key custody resolution gives (relay or
	// direct), used when the gateway route is not taken.
	Fallback Route
	// NodeManaged: this machine's enrolment is managed (an organization's).
	NodeManaged bool
	// OrgOffersGateway: the organization's server answered that the gateway
	// route is on for this member. OrgWhy is its reason when off ("" when it
	// said nothing or could not be asked).
	OrgOffersGateway bool
	OrgWhy           string
	// RowBoundCredentials: the sandbox row's create takes a credential bound
	// to hosts, which the box sees only as a placeholder.
	RowBoundCredentials bool
	// TierEgress: the run's network tier lets the box reach a host at all
	// (false on the none tier).
	TierEgress bool
	// AllowList: whether the target the run asks for enforces a network
	// allow list (Unknown: the node places it and refuses a credential on a
	// target without one, so the create stays safe).
	AllowList Tristate
	// TierWords names the isolation tier in the person's words, for the
	// open-network reason ("" = "this tier").
	TierWords string
	// ToolName is the tool's display name; ToolBaseURLEnv is the
	// environment variable its registry row grounds as its base URL ("" =
	// no grounded base-URL setting).
	ToolName       string
	ToolBaseURLEnv string
	// ToolProvider is the one model provider the tool's base-URL setting
	// serves (its key variable is the one the sandbox service binds); ""
	// when the registry does not name exactly one.
	ToolProvider string
	// BoxNeedsHosts names what in the run needs hosts beyond the gateway
	// (the tool's install from a package registry, a box-side clone); ""
	// when nothing does. The gateway route limits the box to the gateway.
	BoxNeedsHosts string
	// GatewayHost is the gateway's host name; GatewayAddrs what it resolves
	// to (empty = not resolved: a public host is assumed and the node checks).
	GatewayHost  string
	GatewayAddrs []netip.Addr
	// AdmittedCIDRs are the ranges the organization says its sandbox node's
	// operator admitted into its network ceiling for the gateway.
	AdmittedCIDRs []netip.Prefix
	// PrivateReach: whether the run's isolation can reach an admitted
	// private address at all. No on a tier whose node egress dials public
	// addresses only, admitted ranges or not (a SandHold user-space kernel
	// or VM tier); Unknown when the isolation is not pinned.
	PrivateReach Tristate
}

// Codes of a gateway verdict.
const (
	CodeOK             = "ok"
	CodeNotManaged     = "not_managed"
	CodeOrgOff         = "org_off"
	CodeRowNoBinding   = "row_no_bound_credentials"
	CodeTierNoEgress   = "tier_no_egress"
	CodeOpenNetwork    = "open_network"
	CodeToolNoBaseURL  = "tool_no_base_url"
	CodeToolProvider   = "tool_provider_unknown"
	CodeNeedsHosts     = "needs_other_hosts"
	CodePrivateAddress = "private_address"
	CodePublicOnlyTier = "private_address_public_only_tier"
)

// Verdict is what the table answers.
type Verdict struct {
	// Route is the route the run takes ("" when Refused).
	Route Route
	// Refused: the person asked for the gateway route and it cannot be
	// honoured; Why says why, and nothing is created.
	Refused bool
	// GatewayCode and GatewayWhy are the gateway row that decided: CodeOK
	// with the gateway line, or the reason it is unavailable.
	GatewayCode string
	GatewayWhy  string
}

// row is one gateway row: when match holds, the gateway route is
// unavailable for the reason why.
type row struct {
	id    string
	code  string
	match func(Facts) bool
	why   func(Facts) string
}

// rows is the gateway table, walked top-down; the first match decides. The
// last row (G7) always matches: the route is available.
var rows = []row{
	{
		"G1", CodeNotManaged, func(f Facts) bool { return !f.NodeManaged },
		func(Facts) string { return "gateway: offered only on a machine an organization manages" },
	},
	{
		"G2", CodeOrgOff, func(f Facts) bool { return !f.OrgOffersGateway },
		func(f Facts) string {
			if f.OrgWhy != "" {
				return "gateway: " + f.OrgWhy
			}
			return "gateway: your organization has not turned the gateway route on for sandboxes"
		},
	},
	{
		"G3", CodeRowNoBinding, func(f Facts) bool { return !f.RowBoundCredentials },
		func(Facts) string {
			return "gateway: this sandbox service cannot hold a key the box sees only as a placeholder"
		},
	},
	{
		"G3b", CodeTierNoEgress, func(f Facts) bool { return !f.TierEgress },
		func(Facts) string {
			return "gateway: the none network tier lets the box reach no host, not even the gateway; choose proxy_only or internet"
		},
	},
	{
		"G4", CodeOpenNetwork, func(f Facts) bool { return f.AllowList == No },
		func(f Facts) string {
			t := f.TierWords
			if t == "" {
				t = "this"
			}
			return "gateway: the " + t + " tier gives an open network with no allow list, so the box could reach vendors directly; choose a tier with an allow list"
		},
	},
	{
		"G4b", CodeNeedsHosts, func(f Facts) bool { return strings.TrimSpace(f.BoxNeedsHosts) != "" },
		func(f Facts) string {
			return "gateway: the box would reach only the gateway, but " + f.BoxNeedsHosts + " needs other hosts; use a template that already holds the tool and send the workspace from this machine"
		},
	},
	{
		"G5", CodeToolNoBaseURL, func(f Facts) bool { return strings.TrimSpace(f.ToolBaseURLEnv) == "" },
		func(f Facts) string {
			n := f.ToolName
			if n == "" {
				n = "this tool"
			}
			return "gateway: " + n + " has no base-URL setting superbased can point at the gateway, so its model calls would go to its vendor"
		},
	},
	{
		"G5b", CodeToolProvider, func(f Facts) bool { return strings.TrimSpace(f.ToolProvider) == "" },
		func(f Facts) string {
			n := f.ToolName
			if n == "" {
				n = "this tool"
			}
			return "gateway: superbased cannot tell which one model provider " + n + "'s base-URL setting serves, so it cannot bind the right key"
		},
	},
	{
		"G6a", CodePublicOnlyTier, func(f Facts) bool {
			_, private := UnadmittedAddr(f.GatewayAddrs, nil)
			return private && f.PrivateReach == No
		},
		func(f Facts) string {
			a, _ := UnadmittedAddr(f.GatewayAddrs, nil)
			t := f.TierWords
			if t == "" {
				t = "this"
			}
			return fmt.Sprintf("gateway: %s is on the private address %s, and the %s isolation reaches public addresses only (its egress dials no private address, admitted ranges included); pick the container isolation or put the gateway on a public address", f.GatewayHost, a, t)
		},
	},
	{
		"G6", CodePrivateAddress, func(f Facts) bool { _, ok := UnadmittedAddr(f.GatewayAddrs, f.AdmittedCIDRs); return ok },
		func(f Facts) string {
			a, _ := UnadmittedAddr(f.GatewayAddrs, f.AdmittedCIDRs)
			return PrivateAddressWhy(f.GatewayHost, a)
		},
	},
	{
		"G7", CodeOK, func(Facts) bool { return true },
		func(f Facts) string {
			if f.GatewayHost == "" {
				// A launch judges this before the organization is asked:
				// there is no host to name yet.
				return "gateway: available if your organization offers it (asked when a run starts), with a key for this run only"
			}
			return "gateway: " + f.GatewayHost + ", with a key for this run only"
		},
	},
}

// RowIDs lists the table's row ids in order (tests pin one case per row).
func RowIDs() []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.id)
	}
	return out
}

// gatewayRow is the first row that matches f.
func gatewayRow(f Facts) row {
	for _, r := range rows {
		if r.match(f) {
			return r
		}
	}
	return rows[len(rows)-1]
}

// Choose answers the run's route. The gateway route is taken only when
// asked for (beta: off until a live check on a real node); when asked and
// unavailable the run is refused with the reason, never sent another way.
// Any other ask, or none, takes that route or the fallback, and the verdict
// still says whether the gateway route is available and why not.
func Choose(f Facts) Verdict {
	r := gatewayRow(f)
	v := Verdict{GatewayCode: r.code, GatewayWhy: r.why(f)}
	switch {
	case f.Asked == Gateway && r.code == CodeOK:
		v.Route = Gateway
	case f.Asked == Gateway:
		v.Refused = true
	case f.Asked.Valid():
		v.Route = f.Asked
	default:
		v.Route = f.Fallback
	}
	return v
}

// UnadmittedAddr is the first address in addrs a sandbox service would not
// reach (private, loopback, link-local, unspecified or unique-local) that no
// admitted range holds; ok=false when there is none.
func UnadmittedAddr(addrs []netip.Addr, admitted []netip.Prefix) (netip.Addr, bool) {
	for _, a := range addrs {
		a = a.Unmap()
		if !a.IsValid() || !nonPublic(a) {
			continue
		}
		held := false
		for _, p := range admitted {
			if p.Contains(a) {
				held = true
				break
			}
		}
		if !held {
			return a, true
		}
	}
	return netip.Addr{}, false
}

func nonPublic(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsUnspecified() || a.IsInterfaceLocalMulticast()
}

// PrivateAddressWhy is the refusal for a gateway on a private address: the
// sandbox node gives such a name no address until its operator admits the
// range into the organization's network ceiling.
func PrivateAddressWhy(host string, a netip.Addr) string {
	bits := 32
	if a.Is6() {
		bits = 128
	}
	cidr := netip.PrefixFrom(a, bits).String()
	return fmt.Sprintf("gateway: your organization's AI gateway (%s) is on a private address (%s); the sandbox node will not reach it until its operator adds %s to your organization's network ceiling. Ask your SandHold operator to admit it, then record it in the organization's sandbox gateway settings, or use the relay route", host, a, cidr)
}

// BaseURL is the gateway address a tool is pointed at:
// <gateway>/<upstream><suffix> (the org gateway's lane path,
// https://<org host>/ai/<upstream>). gateway has no trailing slash needed;
// suffix is the tool route's own ("/v1" for OpenAI-compatible tools).
func BaseURL(gateway, upstream, suffix string) string {
	return strings.TrimRight(gateway, "/") + "/" + strings.Trim(upstream, "/") + suffix
}

// placeholderShapes are the placeholders sandbox services put in a box in
// place of a bound credential: a fixed prefix and a hex body of a fixed
// length. A request that reaches the gateway still carrying one means the
// service did not swap the value in (it lost it).
var placeholderShapes = []struct {
	service string
	prefix  string
	hexLen  int
}{
	// SandHold: "sandhold-ph-" + 32 hex (contract README placeholder table;
	// the node sets the credential's env variable to it).
	{"SandHold", "sandhold-ph-", 32},
}

// LostBoxCredential reports whether a presented credential is a sandbox
// service's placeholder rather than a key, and which service's: the
// service lost the value it was to put in (SandHold logs
// "credential-lost" when its host egress gateway restarts). The answer is
// for a clear refusal; a new key is never minted for it.
func LostBoxCredential(v string) (string, bool) {
	v = strings.TrimSpace(v)
	for _, s := range placeholderShapes {
		if !strings.HasPrefix(v, s.prefix) {
			continue
		}
		body := v[len(s.prefix):]
		if len(body) != s.hexLen {
			continue
		}
		hex := true
		for _, c := range body {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				hex = false
				break
			}
		}
		if hex {
			return s.service, true
		}
	}
	return "", false
}

// LostCredentialMessage is what the gateway answers a placeholder with.
func LostCredentialMessage(service string) string {
	if service == "" {
		service = "the sandbox"
	}
	return "the " + service + " node lost this run's gateway key (its egress gateway restarted); the agent's model calls cannot succeed. Start a new run; the key is not replaced"
}
