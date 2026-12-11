package sandboxroute

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// ok is a fact set on which every gateway row passes (G7).
func ok() Facts {
	return Facts{
		Asked: Gateway, Fallback: Relay, NodeManaged: true, OrgOffersGateway: true,
		RowBoundCredentials: true, TierEgress: true, AllowList: Yes,
		ToolName: "Claude Code", ToolBaseURLEnv: "ANTHROPIC_BASE_URL", ToolProvider: "anthropic",
		GatewayHost: "gw.acme.example", GatewayAddrs: []netip.Addr{netip.MustParseAddr("203.0.113.7")},
	}
}

// TestChooseOneCasePerRow walks the table: one case per row, in order.
func TestChooseOneCasePerRow(t *testing.T) {
	t.Parallel()
	cases := []struct {
		row, code, want string
		edit            func(*Facts)
	}{
		{"G1", CodeNotManaged, "organization manages", func(f *Facts) { f.NodeManaged = false }},
		{"G2", CodeOrgOff, "has not turned", func(f *Facts) { f.OrgOffersGateway = false }},
		{"G3", CodeRowNoBinding, "placeholder", func(f *Facts) { f.RowBoundCredentials = false }},
		{"G3b", CodeTierNoEgress, "none network tier", func(f *Facts) { f.TierEgress = false }},
		{"G4", CodeOpenNetwork, "the Sealed tier gives an open network", func(f *Facts) { f.AllowList = No; f.TierWords = "Sealed" }},
		{"G4b", CodeNeedsHosts, "the tool's install needs other hosts", func(f *Facts) { f.BoxNeedsHosts = "the tool's install" }},
		{"G5", CodeToolNoBaseURL, "Aider has no base-URL setting", func(f *Facts) { f.ToolBaseURLEnv = ""; f.ToolName = "Aider" }},
		{"G5b", CodeToolProvider, "which one model provider Aider", func(f *Facts) { f.ToolProvider = ""; f.ToolName = "Aider" }},
		{"G6a", CodePublicOnlyTier, "the Sealed isolation reaches public addresses only", func(f *Facts) {
			f.GatewayAddrs = []netip.Addr{netip.MustParseAddr("10.1.2.3")}
			f.AdmittedCIDRs = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
			f.PrivateReach = No
			f.TierWords = "Sealed"
		}},
		{"G6", CodePrivateAddress, "adds 10.1.2.3/32", func(f *Facts) { f.GatewayAddrs = []netip.Addr{netip.MustParseAddr("10.1.2.3")} }},
		{"G7", CodeOK, "gw.acme.example", func(*Facts) {}},
	}
	if got, want := len(cases), len(RowIDs()); got != want {
		t.Fatalf("%d cases for %d rows: one case per row", got, want)
	}
	for i, c := range cases {
		if RowIDs()[i] != c.row {
			t.Fatalf("case %d is %s, row %d is %s", i, c.row, i, RowIDs()[i])
		}
		f := ok()
		c.edit(&f)
		v := Choose(f)
		if v.GatewayCode != c.code || !strings.Contains(v.GatewayWhy, c.want) {
			t.Errorf("%s: got %s %q, want %s containing %q", c.row, v.GatewayCode, v.GatewayWhy, c.code, c.want)
		}
		if c.code == CodeOK {
			if v.Route != Gateway || v.Refused {
				t.Errorf("%s: route %q refused %v", c.row, v.Route, v.Refused)
			}
			continue
		}
		if !v.Refused || v.Route != "" {
			t.Errorf("%s: an asked gateway that is unavailable must be refused, never sent another way; got route %q", c.row, v.Route)
		}
	}
}

// TestChooseNeverPicksGatewayUnasked: the gateway route is beta and taken
// only when asked for; with no ask the fallback runs and the verdict still
// says whether the gateway is available.
func TestChooseNeverPicksGatewayUnasked(t *testing.T) {
	t.Parallel()
	f := ok()
	f.Asked = ""
	v := Choose(f)
	if v.Route != Relay || v.Refused || v.GatewayCode != CodeOK {
		t.Fatalf("got %+v", v)
	}
	f.Asked = Direct
	f.NodeManaged = false
	v = Choose(f)
	if v.Route != Direct || v.Refused || v.GatewayCode != CodeNotManaged {
		t.Fatalf("got %+v", v)
	}
}

// TestIndividualNodeNeverGateway: an individual (unmanaged) node never
// reaches G7, whatever else holds.
func TestIndividualNodeNeverGateway(t *testing.T) {
	t.Parallel()
	f := ok()
	f.NodeManaged = false
	if v := Choose(f); v.Route == Gateway {
		t.Fatalf("an unmanaged node got the gateway route: %+v", v)
	}
}

func TestUnadmittedAddr(t *testing.T) {
	t.Parallel()
	p := netip.MustParseAddr
	admitted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, c := range []struct {
		addrs []netip.Addr
		want  string
	}{
		{[]netip.Addr{p("203.0.113.7")}, ""},
		{[]netip.Addr{p("10.1.2.3")}, ""},
		{[]netip.Addr{p("192.168.1.9")}, "192.168.1.9"},
		{[]netip.Addr{p("127.0.0.1")}, "127.0.0.1"},
		{[]netip.Addr{p("169.254.169.254")}, "169.254.169.254"},
		{[]netip.Addr{p("::ffff:192.168.1.9")}, "192.168.1.9"},
		{[]netip.Addr{p("fd00::1")}, "fd00::1"},
		{[]netip.Addr{p("203.0.113.7"), p("172.16.0.1")}, "172.16.0.1"},
	} {
		a, found := UnadmittedAddr(c.addrs, admitted)
		if (c.want != "") != found || (found && a.String() != c.want) {
			t.Errorf("%v: got %v %v, want %q", c.addrs, a, found, c.want)
		}
	}
	if !strings.Contains(PrivateAddressWhy("gw", p("fd00::1")), "fd00::1/128") {
		t.Fatal("an IPv6 address is admitted as a /128")
	}
}

func TestLostBoxCredential(t *testing.T) {
	t.Parallel()
	ph := "sandhold-ph-" + strings.Repeat("ab", 16)
	for _, c := range []struct {
		v    string
		want bool
	}{
		{ph, true},
		{" " + ph + " ", true},
		{strings.ToUpper(ph[:12]) + ph[12:], false},
		{"sandhold-ph-" + strings.Repeat("a", 31), false},
		{"sandhold-ph-" + strings.Repeat("g", 32), false},
		{"sbo-vk-abc", false},
		{"", false},
	} {
		svc, got := LostBoxCredential(c.v)
		if got != c.want || (got && svc != "SandHold") {
			t.Errorf("%q: got %v %q", c.v, got, svc)
		}
	}
	if m := LostCredentialMessage("SandHold"); !strings.Contains(m, "Start a new run") || !strings.Contains(m, "lost this run's") {
		t.Fatalf("message %q", m)
	}
}

func TestBaseURL(t *testing.T) {
	t.Parallel()
	if got := BaseURL("https://org.example/ai/", "/anthropic/", ""); got != "https://org.example/ai/anthropic" {
		t.Fatal(got)
	}
	if got := BaseURL("https://org.example/ai", "openai", "/v1"); got != "https://org.example/ai/openai/v1" {
		t.Fatal(got)
	}
	if !slices.Equal(Routes(), []Route{Relay, Direct, Gateway}) || Route("x").Valid() {
		t.Fatal("vocabulary")
	}
}

// TestG7WithoutHost: before the organization is asked there is no host to
// name, and the route line says so instead of printing an empty host.
func TestG7WithoutHost(t *testing.T) {
	t.Parallel()
	f := ok()
	f.GatewayHost = ""
	f.GatewayAddrs = nil
	v := Choose(f)
	if v.GatewayCode != CodeOK || strings.Contains(v.GatewayWhy, "gateway: ,") || !strings.Contains(v.GatewayWhy, "asked when a run starts") {
		t.Fatalf("got %+v", v)
	}
}

// TestPublicOnlyTierPublicAddressPasses: a public-only tier is fine with a
// gateway on a public address.
func TestPublicOnlyTierPublicAddressPasses(t *testing.T) {
	t.Parallel()
	f := ok()
	f.PrivateReach = No
	if v := Choose(f); v.GatewayCode != CodeOK {
		t.Fatalf("got %+v", v)
	}
}
