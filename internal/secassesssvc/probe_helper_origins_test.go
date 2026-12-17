package secassesssvc

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// severalOrigins is a probe run whose probe.json lists two addresses (the
// run's own server and a second one), the budget of three requests.
func severalOrigins(t *testing.T, budget int) (*probeHelperRun, *probeHelperServer, *probeHelperServer) {
	t.Helper()
	second := newProbeHelperServer(t)
	other := newProbeHelperServer(t) // a third server the run does not list
	run := newProbeHelperRun(t, probeHelperOpts{cfg: func(c map[string]any) {
		c["origins"] = []string{c["origin"].(string), second.URL}
		c["budget"] = budget
	}})
	return run, second, other
}

// TestProbeHelperSeveralOrigins: one helper, one log, one budget for several
// addresses; a request to an address the run does not list is refused.
func TestProbeHelperSeveralOrigins(t *testing.T) {
	run, second, other := severalOrigins(t, 3)

	// A bare path goes to the first address and the record says so.
	run.probe("GET", "/ok")
	if got := run.last(); got.Origin != run.srv.URL || got.Status != 200 || run.srv.count() != 1 || second.count() != 0 {
		t.Fatalf("first request: %+v, first server saw %d, second %d", got, run.srv.count(), second.count())
	}
	// A full URL goes to the listed address it names.
	run.probe("GET", second.URL+"/ok")
	if got := run.last(); got.Origin != second.URL || got.Status != 200 || second.count() != 1 {
		t.Fatalf("second request: %+v, second server saw %d", got, second.count())
	}
	// An address the run does not list is refused as off_target, nothing sent, and the record names none.
	out := run.probe("GET", other.URL+"/ok")
	probeHelperWantRefused(t, out, run.last(), "off_target")
	if run.last().Origin != "" || other.count() != 0 {
		t.Errorf("an unlisted address: origin %q, the server saw %d requests", run.last().Origin, other.count())
	}
	if !strings.Contains(out.Stderr, "only these addresses are allowed") || !strings.Contains(out.Stderr, run.srv.URL) || !strings.Contains(out.Stderr, second.URL) {
		t.Errorf("the refusal does not say which addresses are allowed: %q", out.Stderr)
	}
	// One budget across both addresses: two requests were sent (the refusal costs none); a third passes, the fourth is over.
	run.probe("GET", second.URL+"/ok")
	out = run.probe("GET", "/ok")
	probeHelperWantRefused(t, out, run.last(), "budget")
}

// TestProbeHelperRedirectNeverChangesAddress: a redirect from one listed
// address to another listed address is blocked, like one to a stranger.
func TestProbeHelperRedirectNeverChangesAddress(t *testing.T) {
	second := newProbeHelperServer(t)
	run := newProbeHelperRun(t, probeHelperOpts{cfg: func(c map[string]any) {
		c["origins"] = []string{c["origin"].(string), second.URL}
	}})
	// The first server's /redir-ext points at evil.example; point another route at the second listed address
	// with a redirecting path of its own: /redir on the first redirects to /ok on the same address (allowed).
	run.probe("GET", "/redir", "--follow")
	if got := run.last(); got.Hops != 1 || got.RedirectBlocked || got.Origin != run.srv.URL {
		t.Fatalf("same-address redirect: %+v", got)
	}
	out := run.probe("GET", "/redir-ext", "--follow")
	if got := run.last(); !got.RedirectBlocked || out.Exit != 0 {
		t.Fatalf("redirect to a stranger: %+v exit %d", got, out.Exit)
	}
}

// TestProbeHelperOriginsConfig: probe.json's origins list is read strictly.
func TestProbeHelperOriginsConfig(t *testing.T) {
	second := newProbeHelperServer(t)
	cases := []struct {
		name string
		edit func(c map[string]any)
	}{
		{"the primary is not first", func(c map[string]any) { c["origins"] = []string{second.URL, c["origin"].(string)} }},
		{"one origin listed", func(c map[string]any) { c["origins"] = []string{c["origin"].(string)} }},
		{"four origins", func(c map[string]any) {
			c["origins"] = []string{c["origin"].(string), second.URL, "http://127.0.0.1:2", "http://127.0.0.1:3"}
		}},
		{"a remote origin", func(c map[string]any) { c["origins"] = []string{c["origin"].(string), "http://example.com:80"} }},
		{"two on one port", func(c map[string]any) {
			c["origins"] = []string{c["origin"].(string), "http://localhost:" + strings.Split(c["origin"].(string), ":")[2]}
		}},
		{"not a list", func(c map[string]any) { c["origins"] = "http://127.0.0.1:9" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			run := newProbeHelperRun(t, probeHelperOpts{cfg: c.edit})
			out := run.probe("GET", "/ok")
			probeHelperWantRefused(t, out, run.last(), "bad_config")
			if run.srv.count() != 0 {
				t.Errorf("the server saw %d requests", run.srv.count())
			}
		})
	}
}

// TestProbeConfigOrigins: probe.json lists origins only for a run of several
// addresses, primary first, and a run of one is the file it always was.
func TestProbeConfigOrigins(t *testing.T) {
	ts, err := secassess.ParseTargets([]secassess.AddressInput{{Name: "frontend", URL: "http://localhost:3000/"}, {Name: "API", URL: "http://localhost:4000/v1"}, {Name: "admin", URL: "http://localhost:5000"}})
	if err != nil {
		t.Fatal(err)
	}
	one := ProbeInput{RunID: probeHelperRunID, Target: ts[0].Target, Budget: 10, PaceRPS: 2}
	several := one
	several.Targets = ts
	a, err := one.ConfigBytes()
	if err != nil {
		t.Fatal(err)
	}
	b, err := several.ConfigBytes()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(a), "origins") {
		t.Errorf("a run of one address lists origins: %s", a)
	}
	const want = `"origins":["http://localhost:3000","http://localhost:4000","http://localhost:5000"]`
	if !strings.Contains(string(b), want) || !strings.Contains(string(b), `"origin":"http://localhost:3000"`) {
		t.Errorf("a run of three does not list its origins, primary first: %s", b)
	}
	// A list that does not start with the primary is refused.
	bad := several
	bad.Targets = []secassess.NamedTarget{ts[1], ts[0]}
	if _, err := bad.ConfigBytes(); err == nil {
		t.Error("a list whose first address is not the target was written")
	}
}

// TestProbeHelperLockoutCountsAcrossAddresses: one account behind a front end
// that proxies its sign-in to the API is one account behind one lock, so the
// tries count by account and path across every address the run lists. Ten tries
// split over two addresses are ten, and the eleventh is refused on either one.
func TestProbeHelperLockoutCountsAcrossAddresses(t *testing.T) {
	run, second, _ := severalOrigins(t, 100)
	for i := 0; i < 5; i++ {
		if out := run.probe("POST", "/login?u="+string(rune('a'+i)), "--account", "alice", "-d", "pw"); out.Exit != 0 {
			t.Fatalf("try %d on the first address: exit %d: %s", i+1, out.Exit, out.Stderr)
		}
		if out := run.probe("POST", second.URL+"/login?u="+string(rune('a'+i)), "--account", "alice", "-d", "pw"); out.Exit != 0 {
			t.Fatalf("try %d on the second address: exit %d: %s", i+1, out.Exit, out.Stderr)
		}
	}
	rows := []struct {
		name string
		args []string
		exit int
	}{
		{"the eleventh on the first address", []string{"POST", "/login", "--account", "alice"}, 3},
		{"the eleventh on the second address", []string{"POST", second.URL + "/login", "--account", "alice"}, 3},
		{"the same path under another spelling on the second address", []string{"POST", second.URL + "/Login/", "--account", "alice"}, 3},
		{"another account on the same path is not counted", []string{"POST", second.URL + "/login", "--account", "bob"}, 0},
		{"the same account on another path is not counted", []string{"POST", "/other", "--account", "alice"}, 0},
	}
	for _, row := range rows {
		if out := run.probe(row.args...); out.Exit != row.exit {
			t.Errorf("%s: exit %d, want %d (%s)", row.name, out.Exit, row.exit, out.Stderr)
		}
	}
	if got := run.srv.count() + second.count(); got != 10+2 {
		t.Errorf("the servers saw %d requests, want the ten tries and the two that are not counted", got)
	}
}
