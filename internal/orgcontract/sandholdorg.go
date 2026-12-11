package orgcontract

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// sandholdorg.go is the managed sandbox body's hosted_sandhold field
// (SandHold phase 3, the node half of the org path): the organization's
// SandHold node, offered to its members the way org_openshell offers the
// org-hosted gateway. It is data only and can only narrow: it never adds
// the sandhold row to a node's backends (the developer's list, the
// component and an explicit choice decide), its isolation floor and network
// list only take away, and its limits only lower. It carries no credential:
// a member reaches the node with a short-lived token the org's Agent Access
// STS mints at the issuer named here (filled by the org server at serve
// time, never authored), bound to the node by its exact audience.
//
// A node applies the body only while it is in force (a managed enrolment
// whose grant holds enforce.sandbox). The server serves the field only to a
// node that advertised SandboxCapabilityHostedSandHold, because the body is
// closed and an older node would refuse it whole.

// SandboxCapabilityHostedSandHold is the token a node sends when it applies
// hosted_sandhold.
const SandboxCapabilityHostedSandHold = "sandbox.hosted_sandhold"

// The bounds of hosted_sandhold's limits (seconds).
const (
	SandHoldOrgMinSeconds         = 60
	SandHoldOrgMaxTimeoutSeconds  = 24 * 3600
	SandHoldOrgMaxLifetimeSeconds = 30 * 24 * 3600
)

// SandboxManagedSandHoldV1 is the organization's SandHold node as its body
// offers it.
type SandboxManagedSandHoldV1 struct {
	// NodeURL is the node's base URL (https; http only for a loopback host,
	// a development node): the exact token audience.
	NodeURL string `json:"node_url"`
	// Issuer is the org's Agent Access STS issuer a member exchanges its
	// enrolment at. The org server fills it when it serves the body; an
	// authored body never carries it.
	Issuer string `json:"issuer,omitempty"`
	// MinIsolation is the weakest isolation class a box may run with
	// (sandboxvocab classes; "" for none). A box the node gives less is
	// deleted before use.
	MinIsolation string `json:"min_isolation,omitempty"`
	// NetworkAllow, when set, is the only hosts a box may reach (an empty
	// list: none); combined with the developer's own list, never more than
	// either.
	NetworkAllow *[]string `json:"network_allow,omitempty"`
	// NetworkStrict asks the node to refuse a create whose network it cannot
	// give as asked, rather than narrow it.
	NetworkStrict bool `json:"network_strict,omitempty"`
	// MaxTimeoutSeconds and MaxLifetimeSeconds lower the node's own
	// [terminal.sandbox.sandhold] timeout_seconds and max_lifetime_seconds
	// (0: no lower cap).
	MaxTimeoutSeconds  int `json:"max_timeout_seconds,omitempty"`
	MaxLifetimeSeconds int `json:"max_lifetime_seconds,omitempty"`
	// RequireOrgConnection: a member's runs on this node use the org
	// connection only; a direct sign-in (an API key) is not used.
	RequireOrgConnection bool `json:"require_org_connection,omitempty"`
}

// SandboxHostedSandHoldForCaller is a sandbox body as served to one caller:
// unchanged when the caller advertised SandboxCapabilityHostedSandHold,
// else without hosted_sandhold.
func SandboxHostedSandHoldForCaller(p SandboxManagedPolicyV1, caps []string) SandboxManagedPolicyV1 {
	if p.HostedSandHold == nil || slices.Contains(caps, SandboxCapabilityHostedSandHold) {
		return p
	}
	p.HostedSandHold = nil
	return p
}

// ValidSandHoldBaseURL reports whether s is a base URL a token may be sent
// to: https with a host and nothing after it (no user, path, query or
// fragment), or http on a loopback host (a development node or STS).
// allowPath admits a path (an issuer may carry one).
func ValidSandHoldBaseURL(s string, allowPath bool) bool {
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.ForceQuery {
		return false
	}
	if u.Path != "" && u.Path != "/" && (!allowPath || strings.Contains(u.Path, "..")) {
		return false
	}
	if s != strings.TrimSpace(s) || strings.ContainsAny(s, " \t\r\n\\") {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		h := u.Hostname()
		if strings.EqualFold(h, "localhost") {
			return true
		}
		ip, err := netip.ParseAddr(h)
		return err == nil && ip.Unmap().IsLoopback()
	}
	return false
}

// validSandHoldHost is a host allow-list entry: a lower-case DNS name with
// at least one dot, or "*." and one (no scheme, port, user or path). An IP
// literal is not a name: the last label must hold a letter.
func validSandHoldHost(s string) bool {
	h := strings.TrimPrefix(s, "*.")
	return strings.Contains(h, ".") && validManagedHost(h) && strings.ContainsAny(h[strings.LastIndex(h, ".")+1:], "abcdefghijklmnopqrstuvwxyz")
}

func (s *SandboxManagedSandHoldV1) validate() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrSandboxManagedBody}, a...)...)
	}
	if !ValidSandHoldBaseURL(s.NodeURL, false) {
		return bad("hosted_sandhold.node_url %q is not a node base URL (https, scheme and host only; http only on a loopback host)", s.NodeURL)
	}
	// One spelling per node: the node compares the published address with
	// its connection's (lowercased) byte for byte. The issuer is the org
	// server's own and is not held to this (its config allows any case).
	if u, err := url.Parse(s.NodeURL); err == nil && u.Host != strings.ToLower(u.Host) {
		return bad("hosted_sandhold.node_url %q: write the host in lowercase", s.NodeURL)
	}
	if s.Issuer != "" && !ValidSandHoldBaseURL(s.Issuer, true) {
		return bad("hosted_sandhold.issuer %q is not an https issuer", s.Issuer)
	}
	if s.MinIsolation != "" && !sandboxvocab.IsoClass(s.MinIsolation).Valid() {
		return bad("hosted_sandhold.min_isolation %q is not an isolation class (one of %v)", s.MinIsolation, sandboxvocab.Classes())
	}
	if s.NetworkAllow != nil {
		if err := checkList("hosted_sandhold.network_allow", *s.NetworkAllow, validSandHoldHost); err != nil {
			return err
		}
	}
	for _, l := range []struct {
		name string
		v    int
		max  int
	}{
		{"max_timeout_seconds", s.MaxTimeoutSeconds, SandHoldOrgMaxTimeoutSeconds},
		{"max_lifetime_seconds", s.MaxLifetimeSeconds, SandHoldOrgMaxLifetimeSeconds},
	} {
		if l.v != 0 && (l.v < SandHoldOrgMinSeconds || l.v > l.max) {
			return bad("hosted_sandhold.%s %d not in %d to %d (0 for no cap)", l.name, l.v, SandHoldOrgMinSeconds, l.max)
		}
	}
	return nil
}
