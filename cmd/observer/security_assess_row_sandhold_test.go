//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// security_assess_row_sandhold_test.go pins the one file that names the SandHold row in
// the box assessment's setup: how its saved profiles and secrets are read into the
// neutral facts, and how the run, fetch and review profiles are offered, over the real
// SandHold client against a fake node. The fake node keeps profiles and secrets in
// memory and records every save with the precondition header it came with.

// shEdgeNode is a fake SandHold node that serves the profile and secret routes.
type shEdgeNode struct {
	mu       sync.Mutex
	profiles map[string]map[string]any
	secrets  []map[string]any
	// refuse lists hosts the organization's network list does not allow: a save that
	// names one is answered 400 in the node's own words.
	refuse []string
	puts   []shEdgePut
	// secretsStatus, when set, is the status the secret list answers with (and no list).
	secretsStatus int
}

type shEdgePut struct {
	name    string
	ifMatch string
	ifNone  string
	allow   []string
}

const shEdgeKey = "test-key-not-a-secret"

func (n *shEdgeNode) client(t *testing.T) *sandhold.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		defer n.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/profiles":
			list := make([]map[string]any, 0, len(n.profiles))
			for _, p := range n.profiles {
				list = append(list, p)
			}
			_ = json.NewEncoder(w).Encode(list)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/secrets" && n.secretsStatus != 0:
			w.WriteHeader(n.secretsStatus)
			_, _ = io.WriteString(w, `{"error":"the secret list is not available"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/secrets":
			_ = json.NewEncoder(w).Encode(map[string]any{"secrets": n.secrets})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v1/profiles/"):
			name := strings.TrimPrefix(r.URL.Path, "/v1/profiles/")
			raw, _ := io.ReadAll(r.Body)
			var body struct {
				Setup struct {
					Network *struct {
						Allow []string `json:"allow"`
					} `json:"network"`
					Secrets []string `json:"secrets"`
				} `json:"setup"`
				About string `json:"about"`
			}
			_ = json.Unmarshal(raw, &body)
			put := shEdgePut{name: name, ifMatch: r.Header.Get("If-Match"), ifNone: r.Header.Get("If-None-Match")}
			if body.Setup.Network != nil {
				put.allow = body.Setup.Network.Allow
			}
			_, have := n.profiles[name]
			if put.ifNone == "*" && have {
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"error":"a profile of that name exists","code":"profile_exists"}`)
				return
			}
			var refused []string
			for _, h := range put.allow {
				if slices.Contains(n.refuse, h) {
					refused = append(refused, h)
				}
			}
			if len(refused) > 0 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "network targets not allowed for this organisation: " + strings.Join(refused, ", ")})
				return
			}
			n.puts = append(n.puts, put)
			p := map[string]any{
				"name": name, "about": body.About, "version": 2, "etag": `"2"`, "mine": true,
				"setup": map[string]any{"isolation": "shared", "network": map[string]any{"allow": put.allow}, "secrets": body.Setup.Secrets},
			}
			n.profiles[name] = p
			_ = json.NewEncoder(w).Encode(p)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"no such route"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return sandhold.NewClient(srv.URL, shEdgeKey)
}

func shEdgeProfile(name, memory string, allow, secrets []string) map[string]any {
	setup := map[string]any{"isolation": "shared", "size": map[string]any{"cpu": "1", "memory": memory}}
	if allow != nil {
		setup["network"] = map[string]any{"allow": allow}
	}
	if secrets != nil {
		setup["secrets"] = secrets
	}
	return map[string]any{"name": name, "version": 1, "etag": `"1"`, "mine": true, "setup": setup}
}

func (n *shEdgeNode) putsOf(name string) []shEdgePut {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []shEdgePut
	for _, p := range n.puts {
		if p.name == name {
			out = append(out, p)
		}
	}
	return out
}

func TestSandholdBoxSetupFactsReadsTheProfilesAsThePlanNeedsThem(t *testing.T) {
	n := &shEdgeNode{profiles: map[string]map[string]any{
		secassess.BoxProfileRun:   shEdgeProfile(secassess.BoxProfileRun, "2Gi", []string{"pypi.org", "proxy.golang.org"}, []string{"TOKEN"}),
		secassess.BoxProfileFetch: shEdgeProfile(secassess.BoxProfileFetch, "1Gi", []string{"github.com"}, nil),
	}}
	setup := sandholdBoxSetup{c: n.client(t)}
	facts, err := setup.Facts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !facts.Offered || facts.PlaceholderPrefix != sandholdPlaceholderPrefix {
		t.Fatalf("facts = %+v", facts)
	}
	run, fetch := facts.Run, facts.Fetch
	if !run.Exists || run.Network != "limited" || run.Secrets != 1 || run.MemoryMiB != 2048 || !slices.Contains(run.Hosts, "proxy.golang.org") {
		t.Fatalf("the run profile read as %+v: it links a secret, so the gate must see one", run)
	}
	if !fetch.Exists || fetch.Network != "limited" || fetch.Secrets != 0 || fetch.MemoryMiB != 1024 {
		t.Fatalf("the fetch profile read as %+v", fetch)
	}
	if len(facts.Review) == 0 {
		t.Fatal("no review provider was read")
	}
	for id, f := range facts.Review {
		if f.SecretExists || f.Profile.Exists || len(f.Linked) != 0 {
			t.Fatalf("provider %s has a key or a profile on a node with neither: %+v", id, f)
		}
	}
}

// TestSandholdBoxSetupFactsReturnsAFailedSecretList: a secret list that failed is not an
// empty one. The words become the setup's ReviewErr and the keys stay unread, so a plan
// that holds the model review is refused (box_setup_unreadable) instead of reading every
// key as absent; the profiles still read, and a plan with no review is not refused for it.
// A node with no secrets route at all has no keys, and that is still read as none.
func TestSandholdBoxSetupFactsReturnsAFailedSecretList(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		wantErr bool
	}{
		{"a node error", http.StatusInternalServerError, true},
		{"signed out", http.StatusUnauthorized, true},
		{"not allowed to list them", http.StatusForbidden, true},
		{"no secrets route", http.StatusNotFound, false},
		{"route not allowed", http.StatusMethodNotAllowed, false},
		{"route not implemented", http.StatusNotImplemented, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := &shEdgeNode{
				profiles: map[string]map[string]any{
					secassess.BoxProfileRun: shEdgeProfile(secassess.BoxProfileRun, "2Gi", []string{"proxy.golang.org"}, nil),
				},
				secretsStatus: tc.status,
			}
			facts, err := sandholdBoxSetup{c: n.client(t)}.Facts(context.Background())
			if err != nil {
				t.Fatalf("the secret list is the review's alone, so its failure is not the setup's: %v", err)
			}
			if tc.wantErr {
				// The keys are unread (never read as absent) and the plan that holds the
				// review is refused with the words; the profiles still read.
				if !strings.Contains(facts.ReviewErr, "read the sandbox's secrets") || len(facts.Review) != 0 {
					t.Fatalf("a failed secret list was read as no keys: facts = %+v", facts)
				}
				if !facts.Offered || !facts.Run.Exists {
					t.Errorf("the profiles were not read beside the failed secret list: %+v", facts)
				}
				return
			}
			if facts.ReviewErr != "" {
				t.Fatalf("a node with no secrets route is not an unreadable setup: %q", facts.ReviewErr)
			}
			if !facts.Offered || !facts.Run.Exists {
				t.Errorf("the profiles were not read: %+v", facts)
			}
			for id, f := range facts.Review {
				if f.SecretExists {
					t.Errorf("provider %s reads as having a key on a node with no secret list", id)
				}
			}
		})
	}
}

func TestSandholdBoxSetupFactsAMissingProfileIsNotAnOpenOne(t *testing.T) {
	n := &shEdgeNode{profiles: map[string]map[string]any{}}
	facts, err := sandholdBoxSetup{c: n.client(t)}.Facts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if facts.Run.Exists || facts.Fetch.Exists {
		t.Fatalf("profiles that are not there read as present: %+v %+v", facts.Run, facts.Fetch)
	}
	if facts.Run.Network == "open" || facts.Fetch.Network == "open" {
		t.Fatal("a missing profile must not read as an open network")
	}
}

func TestSandholdBoxReviewFactsNameTheKeyAndWhatItIsBoundTo(t *testing.T) {
	var provider secassess.BoxReviewProvider
	for _, p := range secassess.BoxReviewProviders() {
		if !p.Free && p.Secret != "" {
			provider = p
			break
		}
	}
	if provider.ID == "" {
		t.Skip("no provider with a key in this build")
	}
	secrets := []sandhold.Secret{{Name: provider.Secret, Hosts: []string{provider.Host}, Bound: true}}
	prof := sandhold.Profile{Name: secassess.BoxReviewProfileName(provider.ID), Setup: sandhold.ProfileSetup{Secrets: []string{provider.Secret}, Network: &sandhold.CreateNetwork{Allow: []string{provider.Host}}}}
	got := sandholdBoxReviewFacts(secrets, []sandhold.Profile{prof})[provider.ID]
	if !got.SecretExists || !got.SecretBound || !slices.Contains(got.SecretHosts, provider.Host) {
		t.Fatalf("the key read as %+v", got)
	}
	if !got.Profile.Exists || got.Profile.Network != "limited" || !slices.Equal(got.Linked, []string{provider.Secret}) {
		t.Fatalf("the review profile read as %+v linking %v", got.Profile, got.Linked)
	}
	plain := sandholdBoxReviewFacts([]sandhold.Secret{{Name: provider.Secret}}, nil)[provider.ID]
	if !plain.SecretExists || plain.SecretBound {
		t.Fatalf("a plain secret read as bound: %+v", plain)
	}
}

func TestSandholdOfferProfilesMakesTheMissingOnesAndLeavesTheRest(t *testing.T) {
	existing := shEdgeProfile(secassess.BoxProfileFetch, "1Gi", []string{"github.com"}, nil)
	n := &shEdgeNode{profiles: map[string]map[string]any{secassess.BoxProfileFetch: existing}}
	res, err := sandholdBoxSetup{c: n.client(t)}.OfferProfiles(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]bool{}
	for _, r := range res {
		byName[r.Name] = r.Created
		if r.Name == secassess.BoxProfileFetch && (!r.Existed || r.Created || r.Updated) {
			t.Fatalf("the fetch profile was there and must be left alone: %+v", r)
		}
	}
	if !byName[secassess.BoxProfileRun] {
		t.Fatalf("the run profile was not made: %+v", res)
	}
	runPuts := n.putsOf(secassess.BoxProfileRun)
	if len(runPuts) != 1 || runPuts[0].ifNone != "*" || runPuts[0].ifMatch != "" {
		t.Fatalf("a new profile is created only where the name is free: %+v", runPuts)
	}
	if got := n.putsOf(secassess.BoxProfileFetch); len(got) != 0 {
		t.Fatalf("an existing profile was saved over with the setting off: %+v", got)
	}
}

func TestSandholdOfferProfilesAddsOnlyMissingExtraHostsToAnExistingProfile(t *testing.T) {
	// A run profile made before the extra hosts: it reaches pypi.org and the person's own
	// host, and lacks the Go module hosts.
	existing := shEdgeProfile(secassess.BoxProfileRun, "2Gi", []string{"pypi.org", "internal.example"}, nil)
	n := &shEdgeNode{profiles: map[string]map[string]any{secassess.BoxProfileRun: existing}}
	res, err := sandholdBoxSetup{c: n.client(t)}.OfferProfiles(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	var run *struct{ added []string }
	for _, r := range res {
		if r.Name == secassess.BoxProfileRun {
			if !r.Existed || !r.Updated {
				t.Fatalf("the run profile result = %+v", r)
			}
			run = &struct{ added []string }{r.Added}
		}
	}
	if run == nil {
		t.Fatal("no result for the run profile")
	}
	puts := n.putsOf(secassess.BoxProfileRun)
	if len(puts) != 1 {
		t.Fatalf("saves = %+v", puts)
	}
	if puts[0].ifMatch != `"1"` || puts[0].ifNone != "" {
		t.Fatalf("the save did not carry the ETag that was read: %+v", puts[0])
	}
	for _, h := range []string{"pypi.org", "internal.example"} {
		if !slices.Contains(puts[0].allow, h) {
			t.Fatalf("the person's own host %s was dropped: %v", h, puts[0].allow)
		}
	}
	for _, h := range run.added {
		if _, extra := secassess.BoxExtraHostOf(h); !extra {
			t.Fatalf("%s is not an extra host and must not be added", h)
		}
	}
	if len(run.added) == 0 {
		t.Fatalf("no extra host was added to a profile that lacked them: %v", puts[0].allow)
	}
}

func TestSandholdOfferProfilesNeverWidensAProfileWithNoNetwork(t *testing.T) {
	existing := shEdgeProfile(secassess.BoxProfileRun, "2Gi", nil, nil)
	n := &shEdgeNode{profiles: map[string]map[string]any{secassess.BoxProfileRun: existing}}
	if _, err := (sandholdBoxSetup{c: n.client(t)}).OfferProfiles(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if got := n.putsOf(secassess.BoxProfileRun); len(got) != 0 {
		t.Fatalf("a profile with no network is the person's choice and was widened: %+v", got)
	}
}

func TestSandholdOfferProfilesLeavesOutAHostTheOrganizationRefuses(t *testing.T) {
	n := &shEdgeNode{profiles: map[string]map[string]any{}, refuse: []string{"sum.golang.org"}}
	res, err := sandholdBoxSetup{c: n.client(t)}.OfferProfiles(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, r := range res {
		if r.Name == secassess.BoxProfileRun {
			if !r.Created {
				t.Fatalf("the run profile was not made without the refused host: %+v", r)
			}
			left = r.Left
		}
	}
	if !slices.Equal(left, []string{"sum.golang.org"}) {
		t.Fatalf("the refused host was not named: %v", left)
	}
	puts := n.putsOf(secassess.BoxProfileRun)
	if len(puts) != 1 || slices.Contains(puts[0].allow, "sum.golang.org") || !slices.Contains(puts[0].allow, "pypi.org") {
		t.Fatalf("the saved list = %+v", puts)
	}
}

func TestSandholdOfferReviewProfileNeedsAKeyBoundToTheProvidersHost(t *testing.T) {
	var provider secassess.BoxReviewProvider
	for _, p := range secassess.BoxReviewProviders() {
		if !p.Free && p.Secret != "" {
			provider = p
			break
		}
	}
	if provider.ID == "" {
		t.Skip("no provider with a key in this build")
	}
	name := secassess.BoxReviewProfileName(provider.ID)
	cases := []struct {
		name    string
		secrets []map[string]any
		made    bool
		problem string
	}{
		{"no key", nil, false, "no secret named " + provider.Secret},
		{"plain key", []map[string]any{{"name": provider.Secret, "hosts": []string{}, "bound": false}}, false, "plain secret"},
		{"key bound elsewhere", []map[string]any{{"name": provider.Secret, "hosts": []string{"elsewhere.example"}, "bound": true}}, false, "elsewhere.example"},
		{"key bound to the host", []map[string]any{{"name": provider.Secret, "hosts": []string{provider.Host}, "bound": true}}, true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := &shEdgeNode{profiles: map[string]map[string]any{}, secrets: c.secrets}
			res, err := sandholdBoxSetup{c: n.client(t)}.OfferReviewProfile(context.Background(), provider.ID)
			if err != nil {
				t.Fatal(err)
			}
			puts := n.putsOf(name)
			if res.Created != c.made || (len(puts) == 1) != c.made {
				t.Fatalf("result %+v, saves %+v", res, puts)
			}
			if c.problem != "" && !strings.Contains(res.Problem, c.problem) {
				t.Fatalf("problem = %q, want it to say %q", res.Problem, c.problem)
			}
			if c.made && (len(puts[0].allow) != 1 || puts[0].allow[0] != provider.Host) {
				t.Fatalf("the review profile reaches %v, want only %s", puts[0].allow, provider.Host)
			}
		})
	}
	if _, err := (sandholdBoxSetup{c: (&shEdgeNode{}).client(t)}).OfferReviewProfile(context.Background(), "no-such-provider"); err == nil {
		t.Fatal("an unknown provider id was accepted")
	}
}

func TestSandholdBoxMemoryAndHostHelpers(t *testing.T) {
	for in, want := range map[string]int{"": 0, "2Gi": 2048, "2048Mi": 2048, "512Mi": 512, "1G": 953, "x": 0, "-1Gi": 0} {
		if got := sandholdBoxMemoryMiB(in); got != want {
			t.Errorf("memory %q = %d, want %d", in, got, want)
		}
	}
	if !sandholdHostListed([]string{"GitHub.com"}, "github.com") || sandholdHostListed([]string{"github.com"}, "gitlab.com") {
		t.Error("host listing is case-insensitive and exact")
	}
	if got := sandholdWithoutHosts([]string{"a.example", "B.example", "c.example"}, []string{"b.EXAMPLE"}); !slices.Equal(got, []string{"a.example", "c.example"}) {
		t.Errorf("without hosts = %v", got)
	}
	ae := &sandhold.APIError{Status: 400, Msg: "network targets not allowed for this organisation: a.example, b.example (the platform floor)"}
	if got := sandholdOrgRefusedHosts(ae); !slices.Equal(got, []string{"a.example", "b.example"}) {
		t.Errorf("refused hosts = %v", got)
	}
	if got := sandholdOrgRefusedHosts(&sandhold.APIError{Status: 500, Msg: "network targets not allowed for this organisation: a.example"}); got != nil {
		t.Errorf("a server error read as an organization refusal: %v", got)
	}
	if got := sandholdOrgRefusedHosts(&sandhold.APIError{Status: 400, Msg: "network targets not allowed for this organisation: bad host!"}); len(got) != 0 {
		t.Errorf("a malformed host was accepted: %v", got)
	}
}
