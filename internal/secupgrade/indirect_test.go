package secupgrade

import (
	"strings"
	"testing"
)

// TestNPMRange walks npm's range forms on the versions that decide them:
// caret and tilde on 0.x, x-ranges, hyphen ranges, "||" and the prerelease
// rule.
func TestNPMRange(t *testing.T) {
	cases := []struct {
		rng, v string
		want   bool
	}{
		{"^1.2.3", "1.9.0", true},
		{"^1.2.3", "2.0.0", false},
		{"^1.2.3", "1.2.2", false},
		{"^0.2.3", "0.2.9", true},
		{"^0.2.3", "0.3.0", false},
		{"^0.0.3", "0.0.3", true},
		{"^0.0.3", "0.0.4", false},
		{"~1.2.3", "1.2.9", true},
		{"~1.2.3", "1.3.0", false},
		{"~1", "1.9.9", true},
		{"1.2.x", "1.2.7", true},
		{"1.2.x", "1.3.0", false},
		{"*", "3.0.0", true},
		{"", "0.0.1", true},
		{"1.2.3 - 2.3", "2.3.9", true},
		{"1.2.3 - 2.3", "2.4.0", false},
		{">=1.0.0 <2", "1.5.0", true},
		{">= 1.0.0", "1.0.0", true},
		{"<1.2", "1.1.9", true},
		{"<1.2", "1.2.0", false},
		{"1.x || >=2.5.0", "2.6.0", true},
		{"1.x || >=2.5.0", "2.4.0", false},
		{"6.9.7", "6.9.7", true},
		{"6.9.7", "6.9.8", false},
		{"^1.2.3", "1.5.0-beta", false},
		{"^1.2.3-beta.1", "1.2.3-beta.2", true},
		{"^1.2.3-beta.1", "1.2.4-beta.1", false},
	}
	for _, c := range cases {
		r, ok := parseNPMRange(c.rng)
		v, vok := parseNPMVersion(c.v)
		if !ok || !vok {
			t.Fatalf("%q / %q did not parse", c.rng, c.v)
		}
		if got := r.satisfies(v); got != c.want {
			t.Errorf("%q satisfies %s = %v, want %v", c.rng, c.v, got, c.want)
		}
	}
	for _, bad := range []string{"latest", "npm:other@^1", "git+https://x/y", "file:../a"} {
		if _, ok := parseNPMRange(bad); ok {
			t.Errorf("%q parsed as a range", bad)
		}
	}
}

// qsFinding is the end-to-end run's npm finding: qs 6.7.0 under express
// 4.17.1, with the advisory's ranges (6.9.6 is still affected).
func qsFinding() Finding {
	return Finding{
		Ecosystem: "npm", Name: "qs", Version: "6.7.0", Suggested: "6.7.3", Relationship: "transitive", RelPath: "package-lock.json",
		Affected: []Range{{Introduced: "0", Fixed: "6.2.4"}, {Introduced: "6.7.0", Fixed: "6.7.3"}, {Introduced: "6.9.0", Fixed: "6.9.7"}},
	}
}

const expressLock = `{"lockfileVersion": 3, "packages": {
 "": {"dependencies": {"express": "4.17.1"}},
 "node_modules/express": {"version": "4.17.1", "dependencies": {"body-parser": "1.19.0", "qs": "6.7.0"}},
 "node_modules/body-parser": {"version": "1.19.0", "dependencies": {"qs": "6.7.0"}},
 "node_modules/qs": {"version": "6.7.0"}}}`

var allPublic = func(string) bool { return true }

// TestNPMChainsAndAnswer: both chains through express are found, and the
// answer skips 4.17.2 (it brings in qs 6.9.6, still affected) for 4.17.3.
// The lookup output is npm view's own shape.
func TestNPMChainsAndAnswer(t *testing.T) {
	f := qsFinding()
	ch, ok := NPMChains([]byte(expressLock), f.Name, f.Version)
	if !ok || len(ch.Chains) != 2 || len(ch.Direct()) != 1 || ch.Direct()[0].Name != "express" {
		t.Fatalf("chains = %+v", ch)
	}
	out := lookupMarker + "deps body-parser\n" + `[{"name":"body-parser","version":"1.19.0","dependencies":{"qs":"6.7.0"}},{"name":"body-parser","version":"1.19.1","dependencies":{"qs":"6.9.6"}},{"name":"body-parser","version":"1.19.2","dependencies":{"qs":"6.9.7"}}]` +
		"\n" + lookupMarker + "deps express\n" + `[{"name":"express","version":"4.17.1","dependencies":{"body-parser":"1.19.0","qs":"6.7.0"}},{"name":"express","version":"4.17.2","dependencies":{"body-parser":"1.19.1","qs":"6.9.6"}},{"name":"express","version":"4.17.3","dependencies":{"body-parser":"1.19.2","qs":"6.9.7"}}]` +
		"\n" + lookupMarker + "versions qs\n" + `["6.7.0","6.9.6","6.9.7"]` + "\n"
	as := NPMAnswers(f, ch, ParseNPMLookup([]byte(out)), allPublic)
	if len(as) != 1 || as[0].Kind != AnswerUpgrade || as[0].To != "4.17.3" || as[0].Brings != "6.9.7" {
		t.Fatalf("answers = %+v", as)
	}
	cs := ChoicesFor(f, Facts{NPMExact: map[string]bool{"express": true}}, Offer{Offered: true, Indirect: true, Manager: ManagerNPM}, &Lookup{Answers: as})
	if len(cs) != 1 || cs[0].ID != "direct:express" || cs[0].Apply != "npm install --save-exact express@4.17.3 --no-audit --no-fund" {
		t.Fatalf("choices = %+v", cs)
	}
}

// TestNPMNoReleaseOffersOverride is the end-to-end run's second npm case:
// request 2.88.2, its last release, still asks for tough-cookie ~2.5.0, so
// the answer is "no release ... yet" and the override is the separate
// choice. When npm prints bare versions (it does when the first release has
// no dependencies and the fields asked for leave it nothing else), the
// answer is "could not tell", never a refresh or "no release".
func TestNPMNoReleaseOffersOverride(t *testing.T) {
	f := Finding{Ecosystem: "npm", Name: "tough-cookie", Version: "2.5.0", Suggested: "4.1.3", Affected: []Range{{Introduced: "0", Fixed: "4.1.3"}}}
	ch := Chains{Chains: []Chain{{{Name: "request", Version: "2.88.2"}, {Name: "tough-cookie", Version: "2.5.0"}}}}
	versions := "\n" + lookupMarker + "versions tough-cookie\n" + `["2.5.0","3.0.1","4.1.3"]` + "\n"
	bare := lookupMarker + "deps request\n" + `["0.8.3","2.88.0","2.88.2"]` + versions
	if as := NPMAnswers(f, ch, ParseNPMLookup([]byte(bare)), allPublic); len(as) != 1 || as[0].Kind != AnswerUnknown {
		t.Fatalf("bare versions read as %+v, want could not tell", as)
	}
	out := lookupMarker + "deps request\n" + `[{"name":"request","version":"0.8.3"},{"name":"request","version":"2.88.0","dependencies":{"tough-cookie":"~2.4.3"}},{"name":"request","version":"2.88.2","dependencies":{"tough-cookie":"~2.5.0"}}]` + versions
	as := NPMAnswers(f, ch, ParseNPMLookup([]byte(out)), allPublic)
	if len(as) != 1 || as[0].Kind != AnswerNone || !strings.Contains(as[0].Words, "No release of request brings in a fixed version of tough-cookie yet") {
		t.Fatalf("answers = %+v", as)
	}
	cs := ChoicesFor(f, Facts{}, Offer{Offered: true, Indirect: true, Manager: ManagerNPM}, &Lookup{Answers: as})
	if len(cs) != 1 || cs[0].Kind != ChoiceOverride || cs[0].Apply != "npm pkg set 'overrides[tough-cookie]=4.1.3' && npm install --no-audit --no-fund" {
		t.Fatalf("choices = %+v", cs)
	}
}

// TestLookupNeverSendsPrivateNames: a name the private-name check refuses
// is left out of the box's script, and its answer is "could not tell".
func TestLookupNeverSendsPrivateNames(t *testing.T) {
	f := qsFinding()
	ch := Chains{Chains: []Chain{{{Name: "@corp/web", Version: "1.0.0"}, {Name: "qs", Version: "6.7.0"}}}}
	public := func(n string) bool { return !strings.HasPrefix(n, "@corp/") }
	script, skipped := NPMLookupScript(f, ch, public)
	if strings.Contains(script, "@corp") || len(skipped) != 1 {
		t.Fatalf("script %q sends a private name (skipped %v)", script, skipped)
	}
	if as := NPMAnswers(f, ch, ParseNPMLookup(nil), public); len(as) != 1 || as[0].Kind != AnswerUnknown {
		t.Fatalf("answers = %+v", as)
	}
}

// TestGoChainAndAnswer is the end-to-end run's Go case: gin v1.8.1 brings in
// golang.org/x/text v0.3.6, and v1.8.2's go.mod requires v0.5.0.
func TestGoChainAndAnswer(t *testing.T) {
	f := Finding{Ecosystem: "Go", Name: "golang.org/x/text", Version: "0.3.6", Suggested: "0.3.8", Affected: []Range{{Introduced: "0", Fixed: "0.3.7"}, {Introduced: "0", Fixed: "0.3.8"}}}
	gomod := []byte("module example.com/app\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.8.1\n\nrequire golang.org/x/text v0.3.6 // indirect\n")
	graph := "example.com/app github.com/gin-gonic/gin@v1.8.1\nexample.com/app golang.org/x/text@v0.3.6\ngithub.com/gin-gonic/gin@v1.8.1 golang.org/x/text@v0.3.6\n"
	ch, ok := GoChains(graph, gomod, f.Name, f.Version)
	if !ok || len(ch.Chains) != 1 || ch.Chains[0][0].Name != "github.com/gin-gonic/gin" {
		t.Fatalf("chains = %+v", ch)
	}
	d := ch.Direct()[0]
	cands, more := GoCandidates(d, []string{"v1.7.0", "v1.8.1", "v1.8.2", "v1.9.0-rc1", "v1.9.0"})
	if len(cands) != 2 || more {
		t.Fatalf("candidates = %v", cands)
	}
	mods := map[string][]byte{
		"v1.8.2": []byte("module github.com/gin-gonic/gin\n\ngo 1.18\n\nrequire golang.org/x/text v0.5.0 // indirect\n"),
		"v1.9.0": []byte("module github.com/gin-gonic/gin\n\ngo 1.18\n\nrequire golang.org/x/text v0.7.0 // indirect\n"),
	}
	if a := GoAnswer(f, d, cands, more, mods); a.Kind != AnswerUpgrade || a.To != "v1.8.2" || a.Brings != "v0.5.0" {
		t.Fatalf("answer = %+v", a)
	}
}

// TestCheckLock reads lock files like the ones the end-to-end trials
// returned.
func TestCheckLock(t *testing.T) {
	if c := CheckLock(qsFinding(), ManagerNPM, "package-lock.json", []byte(expressLock)); !c.Known || !c.Holds {
		t.Errorf("npm before: %+v", c)
	}
	after := strings.ReplaceAll(expressLock, `"version": "6.7.0"`, `"version": "6.9.7"`)
	if c := CheckLock(qsFinding(), ManagerNPM, "package-lock.json", []byte(after)); !c.Known || c.Holds {
		t.Errorf("npm after: %+v", c)
	}
	g := Finding{Ecosystem: "Go", Name: "golang.org/x/text", Version: "0.3.6"}
	if c := CheckLock(g, ManagerGo, "go.mod", []byte("module m\n\ngo 1.21\n\nrequire golang.org/x/text v0.5.0 // indirect\n")); !c.Known || c.Holds {
		t.Errorf("go after: %+v", c)
	}
}
