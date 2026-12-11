package sandhold

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// network.go maps Observer's sandbox network policy onto a SandHold create
// (IP-5): the hosts a box may reach (network.allow) and whether a network
// the node cannot give is refused rather than narrowed (network.strict),
// and reads back what the box actually got (GET /v1/sandboxes/{id}/report,
// contract sandbox-report) so a box that got more is refused and deleted.
// The report keeps the network the box was made with, so the check before
// each extension reads the box's live network instead (GET
// /v1/sandboxes/{id}/network, LiveNetwork), which follows a later POST
// /v1/sandboxes/{id}/network/allow. The host rules are pure: NarrowHosts is
// how two lists (the developer's own and the organization's) combine, and
// ExtraHosts is the readback check.

// Report is the part of a sandbox's report the readback uses: the hosts the
// box's network reaches, its network word and its isolation.
type Report struct {
	ID    string   `json:"id"`
	Allow []string `json:"allow"`
	// AllowSet: the report carried "allow" (an array, even empty). The
	// node always sends it; a report without it is not trusted.
	AllowSet bool `json:"-"`
	// AllowFromSecrets is which of the hosts the box's secrets added, per
	// secret; they are checked like the rest.
	AllowFromSecrets map[string][]string `json:"allowFromSecrets"`
	Network          string              `json:"network"`
	Isolation        string              `json:"isolation"`
	// OpenGateway is the report's openGateway as sent. At the pinned
	// SandHold commit it is a bool, left out when false and true only when
	// the box's egress default action is allow: an open network through the
	// node's host egress gateway. It is kept raw so that anything but
	// absent, null or false (a value of another shape included) is read as
	// an open network (fail closed, SH3 re-review).
	OpenGateway json.RawMessage `json:"openGateway"`
}

// gatewayOpen reports whether the report's openGateway may open the box's
// network: anything but absent, null or false.
func (r Report) gatewayOpen() bool {
	v := strings.TrimSpace(string(r.OpenGateway))
	return v != "" && v != "null" && v != "false"
}

// UnmarshalJSON records whether "allow" was present.
func (r *Report) UnmarshalJSON(b []byte) error {
	type plain Report
	var p struct {
		plain
		Allow *[]string `json:"allow"`
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*r = Report(p.plain)
	if p.Allow != nil {
		r.Allow, r.AllowSet = *p.Allow, true
	}
	return nil
}

// SandboxReport reads a sandbox's report (GET /v1/sandboxes/{id}/report).
func (c *Client) SandboxReport(ctx context.Context, id string) (Report, error) {
	p, err := sandboxPath(id)
	if err != nil {
		return Report{}, err
	}
	var r Report
	if err := c.Do(ctx, http.MethodGet, p+"/report", nil, &r); err != nil {
		return Report{}, err
	}
	r.ID, r.Network, r.Isolation = PlainLine(r.ID), PlainLine(r.Network), PlainLine(r.Isolation)
	for i := range r.Allow {
		r.Allow[i] = PlainLine(r.Allow[i])
	}
	for k, hosts := range r.AllowFromSecrets {
		for i := range hosts {
			hosts[i] = PlainLine(hosts[i])
		}
		r.AllowFromSecrets[k] = hosts
	}
	return r, nil
}

// LiveNetwork is what GET /v1/sandboxes/{id}/network says a box's network
// is now, from the node's engine: its mode, the default action for a host
// no entry names, and the hosts it allows. Unlike the report, it follows a
// later POST /v1/sandboxes/{id}/network/allow. The endpoint is not in the
// contract copy at the pinned commit (SANDHOLD-P3-3 asks SandHold for a
// customer contract fixture), so only these three fields are read and any
// other is ignored.
type LiveNetwork struct {
	Mode          string   `json:"mode"`
	DefaultAction string   `json:"defaultAction"`
	Allow         []string `json:"allow"`
}

// The engine's default actions.
const (
	defaultActionAllow = "allow"
	defaultActionDeny  = "deny"
)

// SandboxNetwork reads a sandbox's live network (GET
// /v1/sandboxes/{id}/network). A box with no network policy is the node's
// 404 ("no network policy"), returned as the error it is.
func (c *Client) SandboxNetwork(ctx context.Context, id string) (LiveNetwork, error) {
	p, err := sandboxPath(id)
	if err != nil {
		return LiveNetwork{}, err
	}
	var n LiveNetwork
	if err := c.Do(ctx, http.MethodGet, p+"/network", nil, &n); err != nil {
		return LiveNetwork{}, err
	}
	n.Mode, n.DefaultAction = PlainLine(n.Mode), PlainLine(n.DefaultAction)
	for i := range n.Allow {
		n.Allow[i] = PlainLine(n.Allow[i])
	}
	return n, nil
}

// liveVerdict is what a live network read says about a box with a list.
type liveVerdict int

const (
	// liveWithin: the box reaches no more than the list.
	liveWithin liveVerdict = iota
	// liveWider: the box reaches more than the list, so it is ended.
	liveWider
	// liveUnread: the answer says nothing the check reads, so it is let
	// through like a failed read (the next extension reads again).
	liveUnread
	// liveUnknown: the answer uses a word this client does not know. That
	// means a newer node, not a widened box (the box was checked when it was
	// made), so the extension is refused and the box is not ended: it runs
	// to its stop time and its work can still be pulled.
	liveUnknown
)

// liveRule is one row of the live network check: the first row whose
// match holds decides.
type liveRule struct {
	name    string
	match   func(asked []string, n LiveNetwork) bool
	verdict liveVerdict
	// why is the plain reason of a wider box.
	why func(asked []string, n LiveNetwork, id string) string
}

// liveRules is the check before each extension, in order. An answer that
// names nothing is unread; an open mode, an allow default and a host no
// asked entry covers each end the box. A mode or default action this client
// does not know refuses the extension without ending the box (fail closed
// on the keep-alive only: a newer node's word is not evidence of a widened
// box, and ending it would lose the run's work). An allow list left out is
// no hosts: the engine's default deny then holds.
var liveRules = []liveRule{
	{
		name:    "says nothing",
		match:   func(_ []string, n LiveNetwork) bool { return n.Mode == "" && n.DefaultAction == "" && n.Allow == nil },
		verdict: liveUnread,
	},
	{
		name:    "open mode",
		match:   func(_ []string, n LiveNetwork) bool { return strings.EqualFold(n.Mode, NetworkOpen) },
		verdict: liveWider,
		why: func(asked []string, _ LiveNetwork, id string) string {
			return fmt.Sprintf("the node says sandbox %s now has an open network, but it was asked for %s", id, hostsWords(asked))
		},
	},
	{
		name:    "allow by default",
		match:   func(_ []string, n LiveNetwork) bool { return strings.EqualFold(n.DefaultAction, defaultActionAllow) },
		verdict: liveWider,
		why: func(asked []string, _ LiveNetwork, id string) string {
			return fmt.Sprintf("the node says sandbox %s now lets through any host its list does not name, but it was asked for %s", id, hostsWords(asked))
		},
	},
	{
		name: "unknown mode",
		match: func(_ []string, n LiveNetwork) bool {
			m := strings.ToLower(n.Mode)
			return m != "" && m != NetworkNone && m != NetworkLimited
		},
		verdict: liveUnknown,
		why: func(asked []string, n LiveNetwork, id string) string {
			return fmt.Sprintf("the node says sandbox %s has a network mode %q this version of Observer does not know, so it cannot check the box is still within %s; the box is not kept alive past its stop time (update Observer)", id, n.Mode, hostsWords(asked))
		},
	},
	{
		name: "unknown default action",
		match: func(_ []string, n LiveNetwork) bool {
			a := strings.ToLower(n.DefaultAction)
			return a != "" && a != defaultActionDeny
		},
		verdict: liveUnknown,
		why: func(asked []string, n LiveNetwork, id string) string {
			return fmt.Sprintf("the node says sandbox %s has a default action %q this version of Observer does not know, so it cannot check the box is still within %s; the box is not kept alive past its stop time (update Observer)", id, n.DefaultAction, hostsWords(asked))
		},
	},
	{
		name:    "hosts outside the list",
		match:   func(asked []string, n LiveNetwork) bool { return len(ExtraHosts(n.Allow, asked)) > 0 },
		verdict: liveWider,
		why: func(asked []string, n LiveNetwork, id string) string {
			return fmt.Sprintf("the node says sandbox %s can now reach %s, more than the %s it was asked for", id, strings.Join(ExtraHosts(n.Allow, asked), ", "), hostsWords(asked))
		},
	},
}

// checkLiveNetwork walks liveRules: the verdict, and for a wider box its
// reason.
func checkLiveNetwork(asked []string, n LiveNetwork, id string) (liveVerdict, string) {
	for _, r := range liveRules {
		if r.match(asked, n) {
			if r.why == nil {
				return r.verdict, ""
			}
			return r.verdict, r.why(asked, n, id)
		}
	}
	return liveWithin, ""
}

// normHost is a host entry as compared: lower case, no trailing dot, no
// surrounding space.
func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

// hostCovered reports whether the allow entry a covers host h: the same
// name, or a "*.suffix" entry covering any name under suffix (and a
// narrower wildcard under it). A bare "*" covers nothing: a wildcard for the
// whole internet is not a host list.
func hostCovered(a, h string) bool {
	a, h = normHost(a), normHost(h)
	if a == "" || h == "" || a == "*" {
		return false
	}
	if a == h {
		return true
	}
	if suffix, ok := strings.CutPrefix(a, "*."); ok {
		bare := strings.TrimPrefix(h, "*.")
		return strings.HasSuffix(bare, "."+suffix)
	}
	return false
}

// ExtraHosts are the hosts in got that no entry of allowed covers (sorted),
// for the readback: a box whose network reaches any of them got more than
// it was asked for.
func ExtraHosts(got, allowed []string) []string {
	var extra []string
	for _, h := range got {
		ok := false
		for _, a := range allowed {
			if hostCovered(a, h) {
				ok = true
				break
			}
		}
		if !ok {
			extra = append(extra, normHost(h))
		}
	}
	sort.Strings(extra)
	return extra
}

// NarrowHosts combines two host lists so the result never reaches more than
// either: nil for a list that is not set (no narrowing from it). With both
// set, an entry of one is kept when the other covers it (the narrower of
// the two spellings wins), so the result is within both lists.
func NarrowHosts(local, org []string, localSet, orgSet bool) ([]string, bool) {
	switch {
	case !localSet && !orgSet:
		return nil, false
	case !orgSet:
		return dedupHosts(local), true
	case !localSet:
		return dedupHosts(org), true
	}
	var out []string
	for _, l := range local {
		for _, o := range org {
			if hostCovered(o, l) {
				out = append(out, l)
				break
			}
		}
	}
	for _, o := range org {
		for _, l := range local {
			if hostCovered(l, o) && !hostCovered(o, l) {
				out = append(out, o)
				break
			}
		}
	}
	return dedupHosts(out), true
}

func dedupHosts(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, h := range in {
		n := normHost(h)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ValidHostEntry reports whether s is a host allow-list entry SandHold
// takes: a lower-case DNS name, or "*." and one, with no scheme, port, user
// or path.
func ValidHostEntry(s string) bool {
	h := strings.TrimPrefix(s, "*.")
	if h == "" || len(s) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.Contains(h, "..") || !strings.Contains(h, ".") {
		return false
	}
	for _, r := range h {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '.' {
			return false
		}
	}
	// A name, never an IP literal: the last label holds a letter.
	return strings.ContainsAny(h[strings.LastIndex(h, ".")+1:], "abcdefghijklmnopqrstuvwxyz")
}

// checkNetworkReadback refuses a box whose report does not show it within
// the hosts asked: a report for another sandbox (or an empty one), a
// network word other than none or limited, a limited network whose hosts
// the report does not list, or a host no asked entry covers (the hosts its
// secrets added included). It never trusts what the report leaves out.
func checkNetworkReadback(asked []string, r Report, id string) error {
	if r.ID != id {
		return fmt.Errorf("the node's report for sandbox %s names %s, so what the box can reach is not known", id, reportID(r.ID))
	}
	if r.gatewayOpen() {
		return fmt.Errorf("the node's report for sandbox %s says openGateway %s, which may give it an open network, but it was asked for %s", id, PlainLine(string(r.OpenGateway)), hostsWords(asked))
	}
	switch strings.ToLower(r.Network) {
	case NetworkNone:
		return nil
	case NetworkLimited:
	case NetworkOpen:
		return fmt.Errorf("the node gave sandbox %s an open network, but it was asked for %s", id, hostsWords(asked))
	case "":
		return fmt.Errorf("the node's report for sandbox %s does not say which network it got (asked for %s)", id, hostsWords(asked))
	default:
		return fmt.Errorf("the node's report for sandbox %s gives a network %q this client does not know (asked for %s)", id, r.Network, hostsWords(asked))
	}
	if !r.AllowSet {
		return fmt.Errorf("the node's report for sandbox %s says its network is limited but does not list the hosts (asked for %s)", id, hostsWords(asked))
	}
	got := append([]string(nil), r.Allow...)
	for _, hosts := range r.AllowFromSecrets {
		got = append(got, hosts...)
	}
	if extra := ExtraHosts(got, asked); len(extra) > 0 {
		return fmt.Errorf("the node gave sandbox %s network to %s, more than the %s it was asked for", id, strings.Join(extra, ", "), hostsWords(asked))
	}
	return nil
}

func reportID(id string) string {
	if id == "" {
		return "no sandbox"
	}
	return "sandbox " + id
}

func hostsWords(h []string) string {
	if len(h) == 0 {
		return "no hosts"
	}
	return "hosts " + strings.Join(h, ", ")
}
