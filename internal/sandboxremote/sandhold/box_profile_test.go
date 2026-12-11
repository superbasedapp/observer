package sandhold

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// box_profile_test.go pins how a box from a profile is fitted to it
// (box_profile.go): the profile's derived network, narrowed by a host list
// in force, never widened by it; Observer's own route host kept; refused
// before the create when the tier or the list cannot give it.

// TestFitProfileNetwork walks the rules, one row each.
func TestFitProfileNetwork(t *testing.T) {
	gw := sandboxremote.BoundCredential{Name: "OBS_KEY", Value: "v", Hosts: []string{"gw.corp.example"}}
	for _, tc := range []struct {
		name    string
		reach   []string
		open    bool
		spec    sandboxremote.BoxSpec
		req     CreateRequest
		refuse  string
		network []string // the create's own allow list (nil: none sent)
		checked []string // the list the box is held to after the create
		listSet bool
		note    string // a part of the note said ("" for none)
	}{
		{
			name:  "no list, internet: the profile's network stands and is read back",
			reach: []string{"pypi.org", "github.com"}, spec: sandboxremote.BoxSpec{Tier: vocab.TierInternet},
			checked: []string{"pypi.org", "github.com"}, listSet: true,
		},
		{
			name: "no list, internet, open profile: stands, no list to hold",
			open: true, spec: sandboxremote.BoxSpec{Tier: vocab.TierInternet},
		},
		{
			name:  "no list, none tier, profile with hosts: refused before create",
			reach: []string{"pypi.org"}, spec: sandboxremote.BoxSpec{Tier: vocab.TierNone}, refuse: "none network tier lets the box reach none",
		},
		{
			name: "no list, proxy_only tier, open profile: refused before create",
			open: true, spec: sandboxremote.BoxSpec{Tier: vocab.TierProxyOnly}, refuse: "an open network",
		},
		{
			name:  "no list, none tier, profile with no network: fine",
			reach: []string{}, spec: sandboxremote.BoxSpec{Tier: vocab.TierNone},
		},
		{
			name:    "a list in force narrows the profile's hosts",
			reach:   []string{"pypi.org", "github.com"},
			spec:    sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"github.com", "npmjs.org"}, AllowHostsSet: true},
			req:     CreateRequest{Network: &CreateNetwork{Allow: []string{"github.com", "npmjs.org"}, Strict: true}},
			network: []string{"github.com"}, checked: []string{"github.com"}, listSet: true,
			note: "The network policy in force left out the profile p1's hosts pypi.org.",
		},
		{
			name:    "a wildcard in the profile keeps the narrower host of the list",
			reach:   []string{"*.github.com"},
			spec:    sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"api.github.com"}, AllowHostsSet: true},
			req:     CreateRequest{Network: &CreateNetwork{Allow: []string{"api.github.com"}}},
			network: []string{"api.github.com"}, checked: []string{"api.github.com"}, listSet: true,
			note: "The network policy in force narrowed the profile p1's *.github.com to api.github.com.",
		},
		{
			name:    "a wildcard narrowed and a host left out, both said",
			reach:   []string{"*.github.com", "pypi.org"},
			spec:    sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"api.github.com", "uploads.github.com"}, AllowHostsSet: true},
			req:     CreateRequest{Network: &CreateNetwork{Allow: []string{"api.github.com", "uploads.github.com"}}},
			network: []string{"api.github.com", "uploads.github.com"}, checked: []string{"api.github.com", "uploads.github.com"}, listSet: true,
			note: "The network policy in force left out the profile p1's hosts pypi.org, and narrowed its *.github.com to api.github.com, uploads.github.com.",
		},
		{
			name:    "a wildcard the list allows whole: nothing said",
			reach:   []string{"*.github.com"},
			spec:    sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"*.github.com", "npmjs.org"}, AllowHostsSet: true},
			req:     CreateRequest{Network: &CreateNetwork{Allow: []string{"*.github.com", "npmjs.org"}}},
			network: []string{"*.github.com"}, checked: []string{"*.github.com"}, listSet: true,
		},
		{
			name:   "the gateway route on proxy_only, profile with hosts: refused, never cut to the route's host",
			reach:  []string{"pypi.org"},
			spec:   sandboxremote.BoxSpec{Tier: vocab.TierProxyOnly, AllowHosts: []string{"gw.corp.example"}, AllowHostsSet: true, RouteOnlyHosts: true, Credentials: []sandboxremote.BoundCredential{gw}},
			req:    CreateRequest{Network: &CreateNetwork{Allow: []string{"gw.corp.example"}, Strict: true}},
			refuse: "proxy_only network tier lets the box reach none",
		},
		{
			name:    "the gateway route alone (no list in force): the profile's hosts plus the route's",
			reach:   []string{"pypi.org", "github.com"},
			spec:    sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"gw.corp.example"}, AllowHostsSet: true, RouteOnlyHosts: true, Credentials: []sandboxremote.BoundCredential{gw}},
			req:     CreateRequest{Network: &CreateNetwork{Allow: []string{"gw.corp.example"}, Strict: true}},
			network: []string{"github.com", "gw.corp.example", "pypi.org"}, checked: []string{"github.com", "gw.corp.example", "pypi.org"}, listSet: true,
		},
		{
			name:    "the gateway route alone, an open profile: narrowed to the route's host, and said",
			open:    true,
			spec:    sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"gw.corp.example"}, AllowHostsSet: true, RouteOnlyHosts: true, Credentials: []sandboxremote.BoundCredential{gw}},
			req:     CreateRequest{Network: &CreateNetwork{Allow: []string{"gw.corp.example"}, Strict: true}},
			network: []string{"gw.corp.example"}, checked: []string{"gw.corp.example"}, listSet: true,
			note: "AI gateway model route needs a strict host list, so the profile p1's open network was narrowed to the gateway's host: gw.corp.example",
		},
		{
			name:    "the gateway route alone, a profile that reaches nothing: the route's host",
			reach:   []string{},
			spec:    sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"gw.corp.example"}, AllowHostsSet: true, RouteOnlyHosts: true, Credentials: []sandboxremote.BoundCredential{gw}},
			req:     CreateRequest{Network: &CreateNetwork{Allow: []string{"gw.corp.example"}, Strict: true}},
			network: []string{"gw.corp.example"}, checked: []string{"gw.corp.example"}, listSet: true,
		},
		{
			name:    "the gateway route's host stays beside the shared hosts, the rest said",
			reach:   []string{"pypi.org", "github.com"},
			spec:    sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"github.com", "gw.corp.example"}, AllowHostsSet: true, Credentials: []sandboxremote.BoundCredential{gw}},
			req:     CreateRequest{Network: &CreateNetwork{Allow: []string{"github.com", "gw.corp.example"}, Strict: true}},
			network: []string{"github.com", "gw.corp.example"}, checked: []string{"github.com", "gw.corp.example"}, listSet: true,
			note: "left out the profile p1's hosts pypi.org",
		},
		{
			name:   "a list and a profile that share no host, with the gateway route: refused, naming the route",
			reach:  []string{"pypi.org", "github.com"},
			spec:   sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"npmjs.org", "gw.corp.example"}, AllowHostsSet: true, Credentials: []sandboxremote.BoundCredential{gw}},
			req:    CreateRequest{Network: &CreateNetwork{Allow: []string{"npmjs.org", "gw.corp.example"}, Strict: true}},
			refuse: "share no host, so a box could reach none of the profile's hosts (only the AI gateway model route's host gw.corp.example",
		},
		{
			name:   "a list in force that is only the route's host is still a list: refused, never widened",
			reach:  []string{"pypi.org"},
			spec:   sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"gw.corp.example"}, AllowHostsSet: true, Credentials: []sandboxremote.BoundCredential{gw}},
			req:    CreateRequest{Network: &CreateNetwork{Allow: []string{"gw.corp.example"}, Strict: true}},
			refuse: "allows no host of its own",
		},
		{
			name:  "a list and a profile that share no host: refused before create",
			reach: []string{"pypi.org"},
			spec:  sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"github.com"}, AllowHostsSet: true},
			req:   CreateRequest{Network: &CreateNetwork{Allow: []string{"github.com"}}}, refuse: "share no host",
		},
		{
			name:    "a list and a profile with no network: none, no list sent",
			reach:   []string{},
			spec:    sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"github.com"}, AllowHostsSet: true},
			req:     CreateRequest{Network: &CreateNetwork{Allow: []string{"github.com"}}},
			checked: []string{}, listSet: true,
		},
		{
			name:    "a list narrows an open profile: the list stands",
			open:    true,
			spec:    sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"github.com"}, AllowHostsSet: true},
			req:     CreateRequest{Network: &CreateNetwork{Allow: []string{"github.com"}}},
			network: []string{"github.com"}, checked: []string{"github.com"}, listSet: true,
			note: "narrowed the profile p1's open network to hosts github.com",
		},
		{
			name:    "a list and the gateway route narrow an open profile: the route's host said as the route's",
			open:    true,
			spec:    sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"npmjs.org", "gw.corp.example"}, AllowHostsSet: true, Credentials: []sandboxremote.BoundCredential{gw}},
			req:     CreateRequest{Network: &CreateNetwork{Allow: []string{"npmjs.org", "gw.corp.example"}, Strict: true}},
			network: []string{"npmjs.org", "gw.corp.example"}, checked: []string{"npmjs.org", "gw.corp.example"}, listSet: true,
			note: "The network policy in force narrowed the profile p1's open network to hosts npmjs.org (and the AI gateway model route's host gw.corp.example).",
		},
		{
			name:    "a list of no host of its own and the gateway route narrow an open profile",
			open:    true,
			spec:    sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHosts: []string{"gw.corp.example"}, AllowHostsSet: true, Credentials: []sandboxremote.BoundCredential{gw}},
			req:     CreateRequest{Network: &CreateNetwork{Allow: []string{"gw.corp.example"}, Strict: true}},
			network: []string{"gw.corp.example"}, checked: []string{"gw.corp.example"}, listSet: true,
			note: "The network policy in force narrowed the profile p1's open network to no host (only the AI gateway model route's host gw.corp.example).",
		},
		{
			name:  "a profile host a create cannot carry: refused",
			reach: []string{"10.0.0.1"}, spec: sandboxremote.BoxSpec{Tier: vocab.TierInternet}, refuse: "cannot carry",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, req := tc.spec, tc.req
			note, err := fitProfileNetwork("p1", tc.reach, tc.open, &spec, &req)
			if tc.refuse != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refuse) {
					t.Fatalf("got %v, want a refusal naming %q", err, tc.refuse)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if (tc.note == "") != (note == "") || !strings.Contains(note, tc.note) {
				t.Errorf("said %q, want %q", note, tc.note)
			}
			var sent []string
			if req.Network != nil {
				sent = req.Network.Allow
			}
			if !slices.Equal(dedupHosts(sent), dedupHosts(tc.network)) || (tc.network == nil) != (sent == nil) {
				t.Errorf("the create asks %v, want %v", sent, tc.network)
			}
			if spec.AllowHostsSet != tc.listSet || !slices.Equal(dedupHosts(spec.AllowHosts), dedupHosts(tc.checked)) {
				t.Errorf("held to %v (set %v), want %v (set %v)", spec.AllowHosts, spec.AllowHostsSet, tc.checked, tc.listSet)
			}
			if req.Network != nil && tc.req.Network != nil && req.Network.Strict != tc.req.Network.Strict {
				t.Errorf("strict %v, want it kept as %v", req.Network.Strict, tc.req.Network.Strict)
			}
			// Never wider than the list in force (the route's host alone is
			// no list in force).
			if tc.spec.AllowHostsSet && !tc.spec.RouteOnlyHosts {
				if extra := ExtraHosts(sent, tc.spec.AllowHosts); len(extra) > 0 {
					t.Errorf("the create asks %v beyond the list in force %v", extra, tc.spec.AllowHosts)
				}
			}
		})
	}
}

// profileNode is a fake node for a create from a profile: the profile, the
// create, the report and the delete.
type profileNode struct {
	profile string
	created string
	report  string
	sent    map[string]any
	deleted bool
	creates int
	// live is the box's live network allow list (GET .../network), read
	// before each extension; extended counts the extensions.
	live     []string
	extended int
}

func (n *profileNode) serve(t *testing.T) *Box {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/profiles/linked":
			_, _ = io.WriteString(w, n.profile)
		case r.Method == "POST" && r.URL.Path == "/v1/sandboxes":
			n.creates++
			_ = json.NewDecoder(r.Body).Decode(&n.sent)
			w.WriteHeader(201)
			_, _ = io.WriteString(w, n.created)
		case r.Method == "GET" && r.URL.Path == "/v1/sandboxes/sb1/report":
			_, _ = io.WriteString(w, n.report)
		case r.Method == "DELETE" && r.URL.Path == "/v1/sandboxes/sb1":
			n.deleted = true
			w.WriteHeader(204)
		case r.Method == "GET" && r.URL.Path == "/v1/sandboxes/sb1/network":
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": NetworkLimited, "defaultAction": "deny", "allow": n.live})
		case r.Method == "POST" && r.URL.Path == "/v1/sandboxes/sb1/timeout":
			n.extended++
			_, _ = io.WriteString(w, `{"id":"sb1","expiresAt":"2026-12-08T12:00:00Z"}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(418)
		}
	}))
	t.Cleanup(srv.Close)
	return &Box{api: NewClient(srv.URL, "k")}
}

// A profile with a bound secret: its derived network is its own host plus
// the secret's two.
const linkedProfile = `{"name":"linked","version":1,"etag":"\"1\"","setup":{"isolation":"shielded","network":{"allow":["pypi.org"]},"secrets":["GH_TOKEN"]},` +
	`"network":{"mode":"limited","allow":["pypi.org","github.com","api.github.com"],"fromProfile":["pypi.org"],"fromSecrets":{"GH_TOKEN":["github.com","api.github.com"]}}}`

// TestBoxFromProfileDerivedNetwork: a box from a profile with secrets is
// held to the profile's derived network, read back from its report; a box
// the node lets reach a host beyond it is refused and deleted.
func TestBoxFromProfileDerivedNetwork(t *testing.T) {
	created := `{"id":"sb1","state":"Running","isolation":"shielded","network":"limited"}`
	ok := `{"id":"sb1","network":"limited","allow":["pypi.org"],"allowFromSecrets":{"GH_TOKEN":["github.com","api.github.com"]}}`
	wide := `{"id":"sb1","network":"limited","allow":["pypi.org","evil.example"],"allowFromSecrets":{"GH_TOKEN":["github.com","api.github.com"]}}`
	spec := sandboxremote.BoxSpec{Template: "linked", FromProfile: true, TimeoutSeconds: 600, Tier: vocab.TierInternet}

	n := &profileNode{profile: linkedProfile, created: created, report: ok}
	if _, err := n.serve(t).Create(context.Background(), spec); err != nil || n.deleted {
		t.Fatalf("a box within the derived network: %v (deleted %v)", err, n.deleted)
	}
	if n.sent["network"] != nil || n.sent["template"] != "linked" {
		t.Errorf("the create sent %v: no network of its own, the profile by name", n.sent)
	}

	n = &profileNode{profile: linkedProfile, created: created, report: wide}
	_, err := n.serve(t).Create(context.Background(), spec)
	if !errors.Is(err, sandboxremote.ErrRefused) || !strings.Contains(err.Error(), "evil.example") || !n.deleted {
		t.Fatalf("a box beyond the derived network: %v (deleted %v)", err, n.deleted)
	}

	// The create's own answer naming a host beyond the profile's network is
	// refused before the report is read.
	n = &profileNode{profile: linkedProfile, created: `{"id":"sb1","state":"Running","isolation":"shielded","network":"limited","allow":["pypi.org","evil.example"]}`, report: ok}
	_, err = n.serve(t).Create(context.Background(), spec)
	if !errors.Is(err, sandboxremote.ErrRefused) || !strings.Contains(err.Error(), "evil.example") || !n.deleted {
		t.Fatalf("an answer beyond the derived network: %v (deleted %v)", err, n.deleted)
	}
}

// TestBoxFromProfileNarrowedByList: with the organization's or the
// machine's host list in force, the create asks the hosts both allow, and
// the box is held to that narrower list.
func TestBoxFromProfileNarrowedByList(t *testing.T) {
	n := &profileNode{
		profile: linkedProfile,
		created: `{"id":"sb1","state":"Running","isolation":"shielded","network":"limited","allow":["github.com"]}`,
		report:  `{"id":"sb1","network":"limited","allow":["github.com"]}`,
	}
	spec := sandboxremote.BoxSpec{Template: "linked", FromProfile: true, TimeoutSeconds: 600, Tier: vocab.TierInternet, AllowHosts: []string{"github.com", "registry.npmjs.org"}, AllowHostsSet: true}
	if _, err := n.serve(t).Create(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	net, _ := n.sent["network"].(map[string]any)
	if got, _ := json.Marshal(net["allow"]); string(got) != `["github.com"]` {
		t.Fatalf("the create asked %s, want only the host both lists allow", got)
	}

	// A report wider than the narrowed list (a host the profile has but the
	// list in force does not) is refused.
	n = &profileNode{
		profile: linkedProfile,
		created: `{"id":"sb1","state":"Running","isolation":"shielded","network":"limited"}`,
		report:  `{"id":"sb1","network":"limited","allow":["github.com","pypi.org"]}`,
	}
	_, err := n.serve(t).Create(context.Background(), spec)
	if !errors.Is(err, sandboxremote.ErrRefused) || !strings.Contains(err.Error(), "pypi.org") || !n.deleted {
		t.Fatalf("a box wider than the narrowed list: %v (deleted %v)", err, n.deleted)
	}

	// No shared host: refused before any create.
	n = &profileNode{profile: linkedProfile}
	_, err = n.serve(t).Create(context.Background(), sandboxremote.BoxSpec{Template: "linked", FromProfile: true, TimeoutSeconds: 600, Tier: vocab.TierInternet, AllowHosts: []string{"registry.npmjs.org"}, AllowHostsSet: true})
	if err == nil || !strings.Contains(err.Error(), "share no host") || n.creates != 0 {
		t.Fatalf("no shared host: %v (creates %d)", err, n.creates)
	}
}

// TestBoxFromProfileFloor: a launch floor weaker than the profile's
// isolation is not sent (what a create says wins on the node, so it would
// lower the profile's), a stronger one is, and a box below the profile is
// refused and deleted.
func TestBoxFromProfileFloor(t *testing.T) {
	for _, tc := range []struct {
		floor   vocab.IsoClass
		sent    string
		got     string
		refused bool
	}{
		{vocab.ClassContainer, "", "sealed", false},
		{"", "", "sealed", false},
		{vocab.ClassHWVM, "vault", "vault", false},
		{"", "", "shielded", true},
	} {
		var sent map[string]any
		deleted := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == "GET" && r.URL.Path == "/v1/profiles/tools":
				_, _ = io.WriteString(w, `{"name":"tools","version":3,"etag":"\"3\"","setup":{"isolation":"sealed","network":{"allow":["deb.debian.org"]},"packages":["jq"]}}`)
			case r.Method == "POST" && r.URL.Path == "/v1/sandboxes":
				_ = json.NewDecoder(r.Body).Decode(&sent)
				w.WriteHeader(201)
				_, _ = io.WriteString(w, `{"id":"sb1","state":"Running","isolation":"`+tc.got+`","network":"limited","packages":["jq"]}`)
			case r.Method == "GET" && r.URL.Path == "/v1/sandboxes/sb1/report":
				// The box's hosts, read back against the profile's network.
				_, _ = io.WriteString(w, `{"id":"sb1","network":"limited","allow":["deb.debian.org"],"isolation":"`+tc.got+`"}`)
			case r.Method == "DELETE" && r.URL.Path == "/v1/sandboxes/sb1":
				deleted = true
				w.WriteHeader(204)
			default:
				t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
				w.WriteHeader(418)
			}
		}))
		b := &Box{api: NewClient(srv.URL, "k")}
		_, err := b.Create(context.Background(), sandboxremote.BoxSpec{Template: "tools", FromProfile: true, TimeoutSeconds: 600, Tier: vocab.TierInternet, Isolation: tc.floor})
		srv.Close()
		if got, _ := sent["isolation"].(string); got != tc.sent || sent["template"] != "tools" {
			t.Errorf("floor %q: sent %v", tc.floor, sent)
		}
		if tc.refused != (err != nil) || tc.refused != deleted {
			t.Errorf("floor %q, got %s: err %v, deleted %v", tc.floor, tc.got, err, deleted)
		}
	}
}

// TestBoxFromProfileGatewayRoute is the hosted terminal launch's spec on
// the gateway model route (a bound credential for the gateway host, the
// host list holding that host): with no list in force the box gets the
// profile's derived network plus the gateway host, asked strictly; with a
// list in force that shares no host with the profile, the create is
// refused before any box, naming the route, never cut to the gateway host
// alone; with a list that shares some, the hosts left out are said.
func TestBoxFromProfileGatewayRoute(t *testing.T) {
	const gwHost = "gw.corp.example"
	cred := sandboxremote.BoundCredential{Name: "ANTHROPIC_API_KEY", Value: "sbo-vk-notarealkeybutlongenough0000000000", Hosts: []string{gwHost}}
	answer := func(allow string) string {
		return `{"id":"sb1","state":"Running","isolation":"shielded","network":"limited","allow":` + allow +
			`,"credentials":[{"name":"ANTHROPIC_API_KEY","hosts":["` + gwHost + `"],"placeholder":"sandhold-ph-0123456789abcdef0123456789abcdef"}]}`
	}
	spec := func(hosts []string, routeOnly bool) sandboxremote.BoxSpec {
		return sandboxremote.BoxSpec{
			Template: "linked", FromProfile: true, TimeoutSeconds: 600, Tier: vocab.TierInternet,
			AllowHosts: hosts, AllowHostsSet: true, StrictNetwork: true, RouteOnlyHosts: routeOnly,
			Credentials: []sandboxremote.BoundCredential{cred},
		}
	}

	// The route alone: the profile's hosts and the gateway's.
	all := `["api.github.com","github.com","gw.corp.example","pypi.org"]`
	n := &profileNode{profile: linkedProfile, created: answer(all), report: answer(all)}
	info, err := n.serve(t).Create(context.Background(), spec([]string{gwHost}, true))
	if err != nil || info.ProfileNote != "" {
		t.Fatalf("the route alone: %v (note %q)", err, info.ProfileNote)
	}
	net, _ := n.sent["network"].(map[string]any)
	if got, _ := json.Marshal(net["allow"]); string(got) != all || net["strict"] != true {
		t.Fatalf("the route alone asked %s (strict %v), want the profile's hosts and the gateway's, strictly", got, net["strict"])
	}

	// A list in force that shares no host with the profile: refused before
	// any create, naming the route.
	n = &profileNode{profile: linkedProfile}
	_, err = n.serve(t).Create(context.Background(), spec([]string{"registry.npmjs.org", gwHost}, false))
	if err == nil || !strings.Contains(err.Error(), "share no host") || !strings.Contains(err.Error(), "AI gateway model route") || n.creates != 0 {
		t.Fatalf("no shared host on the route: %v (creates %d)", err, n.creates)
	}

	// A list that shares github.com: that and the gateway, the rest said.
	some := `["github.com","gw.corp.example"]`
	n = &profileNode{profile: linkedProfile, created: answer(some), report: answer(some)}
	info, err = n.serve(t).Create(context.Background(), spec([]string{"github.com", gwHost}, false))
	if err != nil {
		t.Fatal(err)
	}
	net, _ = n.sent["network"].(map[string]any)
	if got, _ := json.Marshal(net["allow"]); string(got) != some {
		t.Fatalf("a shared host on the route asked %s", got)
	}
	if want := "The network policy in force left out the profile linked's hosts api.github.com, pypi.org."; info.ProfileNote != want {
		t.Errorf("said %q, want %q", info.ProfileNote, want)
	}
}

// TestBoxFromProfileGatewayRouteExtends: a box from a profile on the
// gateway model route with no list in force is made with the profile's
// hosts beside the gateway's, reports that list back (AskedHosts), and,
// rechecked against it at each extension as the run does, is extended, not
// ended. Rechecked against the gateway's host alone (the run's list before
// the create fitted the profile) the same box reads as wider and is ended:
// the list a recheck uses must be the one the create asked for.
func TestBoxFromProfileGatewayRouteExtends(t *testing.T) {
	const gwHost = "gw.corp.example"
	cred := sandboxremote.BoundCredential{Name: "ANTHROPIC_API_KEY", Value: "sbo-vk-notarealkeybutlongenough0000000000", Hosts: []string{gwHost}}
	all := []string{"api.github.com", "github.com", gwHost, "pypi.org"}
	allJSON, _ := json.Marshal(all)
	answer := `{"id":"sb1","state":"Running","isolation":"shielded","network":"limited","allow":` + string(allJSON) +
		`,"credentials":[{"name":"ANTHROPIC_API_KEY","hosts":["` + gwHost + `"],"placeholder":"sandhold-ph-0123456789abcdef0123456789abcdef"}]}`
	spec := sandboxremote.BoxSpec{
		Template: "linked", FromProfile: true, TimeoutSeconds: 600, Tier: vocab.TierInternet,
		AllowHosts: []string{gwHost}, AllowHostsSet: true, StrictNetwork: true, RouteOnlyHosts: true,
		Credentials: []sandboxremote.BoundCredential{cred},
	}
	ctx := context.Background()

	n := &profileNode{profile: linkedProfile, created: answer, report: answer, live: all}
	b := n.serve(t)
	info, err := b.Create(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if !info.AskedHostsSet || !slices.Equal(info.AskedHosts, all) {
		t.Fatalf("the create reported asking %v (%v), want %v", info.AskedHosts, info.AskedHostsSet, all)
	}
	for i := range 2 {
		// The run hands the recorded list back before each extension.
		b.RecheckNetwork("sb1", info.AskedHosts)
		if _, err := b.Extend(ctx, "sb1", 300); err != nil {
			t.Fatalf("extension %d of a box within the list it was made with: %v", i+1, err)
		}
	}
	if n.extended != 2 || n.deleted {
		t.Fatalf("extended %d times (deleted %v), want 2 and kept", n.extended, n.deleted)
	}

	// The regression this guards: the gateway's host alone as the recheck
	// list ends a box that is exactly what the create asked for.
	b.RecheckNetwork("sb1", []string{gwHost})
	if _, err := b.Extend(ctx, "sb1", 300); !errors.Is(err, sandboxremote.ErrNetworkWider) || !n.deleted {
		t.Fatalf("rechecked against the gateway host alone: %v (deleted %v), want the box read as wider", err, n.deleted)
	}
}

// TestBoxConfiguredTemplateNotRead: a template the launch did not name as a
// profile (a configured one) is not read before the create and keeps its
// own path, as before profiles: no profile call, the node starts it as it
// stands, and no refusal on a tier or a name the profile rules would make.
func TestBoxConfiguredTemplateNotRead(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/sandboxes":
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"id":"sb1","state":"Running","isolation":"shielded","network":"none"}`)
		default:
			w.WriteHeader(418)
		}
	}))
	t.Cleanup(srv.Close)
	b := &Box{api: NewClient(srv.URL, "k")}
	for _, tmpl := range []string{"linked", "Base_Image"} {
		calls = nil
		if _, err := b.Create(context.Background(), sandboxremote.BoxSpec{Template: tmpl, TimeoutSeconds: 600, Tier: vocab.TierProxyOnly}); err != nil {
			t.Fatalf("configured template %s: %v", tmpl, err)
		}
		if !slices.Equal(calls, []string{"POST /v1/sandboxes"}) {
			t.Errorf("configured template %s made %v, want the create alone", tmpl, calls)
		}
	}
}
