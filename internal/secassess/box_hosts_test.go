package secassess

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func boxGoFacts() BoxFacts {
	f := boxGoodFacts()
	f.Rows[0].Setup.Run.Hosts = []string{"deb.debian.org", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "proxy.golang.org", "sum.golang.org"}
	f.Rows[0].Setup.Fetch.Hosts = []string{"github.com", "gitlab.com", "bitbucket.org"}
	f.GoModules = true
	return f
}

func TestBoxRunBoxHostsApplyOnlyToAGoProject(t *testing.T) {
	prof := []string{"deb.debian.org", "proxy.golang.org", "sum.golang.org"}
	p := BoxRunBoxHosts(BoxHostsIn{GoModules: true, Profile: prof})
	if len(p.Drop) != 0 || len(p.Allowed) != 2 || p.Allowed[0].Why != "Go modules for your tests" {
		t.Fatalf("go project: %+v", p)
	}
	p = BoxRunBoxHosts(BoxHostsIn{GoModules: false, Profile: prof})
	if !slices.Equal(p.Drop, []string{"proxy.golang.org", "sum.golang.org"}) || len(p.Allowed) != 0 {
		t.Fatalf("not go: %+v", p)
	}
	p = BoxRunBoxHosts(BoxHostsIn{Off: true, GoModules: true, Profile: prof})
	if !slices.Equal(p.Drop, []string{"proxy.golang.org", "sum.golang.org"}) || len(p.Withheld) != 2 || len(p.Allowed) != 0 {
		t.Fatalf("off: %+v", p)
	}
	p = BoxRunBoxHosts(BoxHostsIn{GoModules: true, Profile: []string{"deb.debian.org"}})
	if len(p.Missing) != 2 || len(p.Drop) != 0 {
		t.Fatalf("missing: %+v", p)
	}
}

func TestBoxFetchBoxHostsOnlyTheRepositorysHost(t *testing.T) {
	prof := []string{"github.com", "gitlab.com", "bitbucket.org"}
	p := BoxFetchBoxHosts(BoxHostsIn{RepoHost: "gitlab.com", Profile: prof})
	if !slices.Equal(p.Drop, []string{"bitbucket.org"}) || len(p.Allowed) != 1 || p.Allowed[0].Host != "gitlab.com" {
		t.Fatalf("gitlab: %+v", p)
	}
	p = BoxFetchBoxHosts(BoxHostsIn{RepoHost: "github.com", Profile: prof})
	if !slices.Equal(p.Drop, []string{"gitlab.com", "bitbucket.org"}) || len(p.Allowed) != 0 {
		t.Fatalf("github: %+v", p)
	}
	p = BoxFetchBoxHosts(BoxHostsIn{Off: true, RepoHost: "gitlab.com", Profile: prof})
	if !slices.Equal(p.Drop, []string{"gitlab.com", "bitbucket.org"}) || len(p.Withheld) != 1 {
		t.Fatalf("off: %+v", p)
	}
}

func TestBoxPlanSaysWhichExtraHostsAreAllowed(t *testing.T) {
	r := BoxRequest{Steps: []string{"sast", "tests"}, TestCommand: "go test ./...", RunConfirm: true}
	g := BoxEligible(boxGoFacts(), r, false)
	if !g.OK || !BoxHasStep(g.Run, BoxTests) {
		t.Fatalf("%+v", g)
	}
	if !g.Hosts.On || !strings.Contains(g.Hosts.Words, "Allowed: proxy.golang.org, sum.golang.org (Go modules for your tests)") {
		t.Fatalf("words %q", g.Hosts.Words)
	}
	// Not a Go project: no extra host, and the plan says so.
	f := boxGoFacts()
	f.GoModules = false
	g = BoxEligible(f, r, false)
	if len(g.Hosts.Allowed) != 0 || !strings.Contains(g.Hosts.Words, "No extra hosts") {
		t.Fatalf("not go: %+v", g.Hosts)
	}
}

// With the extra hosts off, a Go project's tests are not run and say the module host is
// not allowed: never a result they could not have had.
func TestBoxGoTestsSayTheModuleHostIsNotAllowedWhenOff(t *testing.T) {
	r := BoxRequest{Steps: []string{"sast", "tests"}, TestCommand: "go test ./...", RunConfirm: true, NoExtraHosts: true}
	g := BoxEligible(boxGoFacts(), r, false)
	if !g.OK || BoxHasStep(g.Run, BoxTests) || g.RunBox {
		t.Fatalf("%+v", g)
	}
	sk := g.Skipped[len(g.Skipped)-1]
	if sk.Step != BoxTests || sk.Code != BoxRefusalHostOff || !strings.Contains(sk.Reason, "module host is not allowed") || !strings.Contains(sk.Reason, "for this run") {
		t.Fatalf("%+v", sk)
	}
	if !strings.Contains(g.Hosts.Words, "switched off for this run") {
		t.Fatalf("words %q", g.Hosts.Words)
	}
	// The setting switches them off for every run, and the request carries it.
	f := boxGoFacts()
	f.ExtraHostsOff = true
	r.NoExtraHosts = false
	g = BoxEligible(f, r, false)
	if !g.Request.NoExtraHosts || BoxHasStep(g.Run, BoxTests) || !strings.Contains(g.Skipped[len(g.Skipped)-1].Reason, "in Settings") {
		t.Fatalf("setting: %+v", g)
	}
	// Only the tests: nothing left to run is refused, with the reason.
	r = BoxRequest{Steps: []string{"tests"}, TestCommand: "go test ./...", RunConfirm: true, NoExtraHosts: true}
	if g := BoxEligible(boxGoFacts(), r, false); g.OK || g.Rule != "B6" || g.Code != BoxRefusalHostOff {
		t.Fatalf("only tests: %+v", g)
	}
	// A profile that lacks the hosts says so too.
	f = boxGoFacts()
	f.Rows[0].Setup.Run.Hosts = []string{"deb.debian.org"}
	g = BoxEligible(f, BoxRequest{Steps: []string{"sast", "tests"}, TestCommand: "go test ./...", RunConfirm: true}, false)
	if BoxHasStep(g.Run, BoxTests) || g.Skipped[len(g.Skipped)-1].Code != BoxRefusalHostMissing {
		t.Fatalf("missing: %+v", g)
	}
	// A vendored project needs no host and runs.
	if BoxGoNeedsModules([]byte("module a\nrequire b v1.0.0\n"), true) {
		t.Fatal("vendored")
	}
}

func TestBoxRepositoryOnAnExtraHost(t *testing.T) {
	r := BoxRequest{RepoURL: "https://gitlab.com/a/b", Commit: strings.Repeat("c", 40), Steps: []string{"sast"}}
	f := boxGoFacts()
	f.RemoteCloneAllowed, f.RepoHostListed, f.ProjectOnDisk = true, true, false
	g := BoxEligible(f, r, false)
	if !g.OK || len(g.Hosts.Allowed) != 1 || !strings.Contains(g.Hosts.Words, "gitlab.com (to fetch your repository from GitLab)") {
		t.Fatalf("%+v", g)
	}
	r.NoExtraHosts = true
	if g := BoxEligible(f, r, false); g.OK || g.Code != BoxRefusalHostOff || !strings.Contains(g.Reason, "gitlab.com is not allowed") {
		t.Fatalf("off: %+v", g)
	}
	r.NoExtraHosts = false
	f.Rows[0].Setup.Fetch.Hosts = []string{"github.com"}
	if g := BoxEligible(f, r, false); g.OK || g.Code != BoxRefusalHostMissing {
		t.Fatalf("missing: %+v", g)
	}
	// A repository's tests: the plan cannot know it is a Go project, and says so.
	f = boxGoFacts()
	f.RemoteCloneAllowed, f.RepoHostListed, f.ProjectOnDisk, f.GoModules = true, true, false, false
	g = BoxEligible(f, BoxRequest{RepoURL: "https://github.com/a/b", Commit: strings.Repeat("c", 40), Steps: []string{"tests"}, TestCommand: "go test ./...", RunConfirm: true}, false)
	if !g.OK || !g.Hosts.RepoUnknown || !strings.Contains(g.Hosts.Words, "only if the repository turns out to be a Go project") {
		t.Fatalf("repo tests: %+v", g.Hosts)
	}
}

func TestBoxGoNeedsModules(t *testing.T) {
	for in, want := range map[string]bool{
		"module a\n\ngo 1.21\n":                                         false,
		"module a\nrequire github.com/x/y v1.2.3\n":                     true,
		"module a\nrequire (\n\tgithub.com/x/y v1.2.3 // indirect\n)\n": true,
		"module a\nrequire (\n)\n":                                      false,
		"module a\n// require x v1\n":                                   false,
	} {
		if got := BoxGoNeedsModules([]byte(in), false); got != want {
			t.Errorf("%q: %v", in, got)
		}
	}
}

func TestBoxReportSaysTheExtraHosts(t *testing.T) {
	hosts := []BoxExtraHost{{Host: "proxy.golang.org", Box: "run", Group: BoxExtraGo, Why: "Go modules for your tests"}, {Host: "sum.golang.org", Box: "run", Group: BoxExtraGo, Why: "Go modules for your tests"}}
	d := BoxDoc{RunID: "r", MoreBoxes: []BoxPostureRecord{{Box: "run", Network: "limited", Accepted: true}}, ExtraHosts: hosts}
	md := BoxReportMarkdown(d, nil)
	if !strings.Contains(md, "## Where it ran") || !strings.Contains(md, "this run allowed: proxy.golang.org, sum.golang.org (Go modules for your tests)") {
		t.Fatal(md)
	}
	d.ExtraHosts, d.ExtraHostsOff = nil, true
	if md := BoxReportMarkdown(d, nil); !strings.Contains(md, "Extra hosts were switched off for this run") {
		t.Fatal(md)
	}
	if w := BoxReasonWords(BoxReasonHostNotAllowed); !strings.Contains(w, "not allowed") && !strings.Contains(w, "was not allowed") {
		t.Fatal(w)
	}
}

// The web's copy of the extra hosts is this file's list.
func TestBoxExtraHostsMatchTheWeb(t *testing.T) {
	b, err := os.ReadFile("../../web/src/lib/secAssessBox.ts")
	if err != nil {
		t.Skip("no web tree")
	}
	m := regexp.MustCompile(`BOX_EXTRA_HOSTS: readonly string\[\] = \[([^\]]*)\]`).FindSubmatch(b)
	if m == nil {
		t.Fatal("BOX_EXTRA_HOSTS not found")
	}
	var web []string
	for _, p := range strings.Split(string(m[1]), ",") {
		web = append(web, strings.Trim(strings.TrimSpace(p), `"`))
	}
	var want []string
	for _, e := range BoxExtraHosts() {
		want = append(want, e.Host)
		if !strings.Contains(string(b), `"`+e.Host+`": "`+e.Why+`"`) {
			t.Errorf("the web's reason for %s is not %q", e.Host, e.Why)
		}
	}
	if !slices.Equal(web, want) {
		t.Fatalf("web %v, go %v", web, want)
	}
}
