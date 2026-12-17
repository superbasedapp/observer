package secupgrade

import (
	"strings"
	"testing"
)

// TestBringsIn: ejs 2.7.4 to 3.1.10 changes ejs and adds its new
// dependencies; the words say what the database found, or that it was not
// checked.
func TestBringsIn(t *testing.T) {
	before := []byte(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"ejs":"2.7.4"}},
"node_modules/ejs":{"version":"2.7.4"}}}`)
	after := []byte(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"ejs":"3.1.10"}},
"node_modules/ejs":{"version":"3.1.10"},"node_modules/jake":{"version":"10.9.2"},
"node_modules/async":{"version":"3.2.6"},"node_modules/minimatch":{"version":"5.1.6"},
"node_modules/jake/node_modules/minimatch":{"version":"3.1.2"}}}`)
	b, ok1 := LockPackages(ManagerNPM, before)
	a, ok2 := LockPackages(ManagerNPM, after)
	if !ok1 || !ok2 || len(b) != 1 || len(a) != 5 {
		t.Fatalf("lock packages: %v %v %v %v", b, ok1, a, ok2)
	}
	added, changed, capped := NewVersions(b, a)
	if len(added) != 4 || len(changed) != 1 || changed[0] != (Pkg{Name: "ejs", Version: "3.1.10"}) || capped {
		t.Fatalf("new versions: %v %v %v", added, changed, capped)
	}
	vuln := []VulnerablePkg{{Pkg: Pkg{Name: "minimatch", Version: "3.1.2"}, Advisories: []string{"GHSA-f8q6-p94x-37v3"}}}
	cases := []struct {
		name       string
		vulnerable []VulnerablePkg
		checked    bool
		notChecked string
		want       string
	}{
		{"nothing known", nil, true, "", "The upgrade adds 4 packages and changes 1: no new known vulnerabilities."},
		{"one known", vuln, true, "", "The upgrade adds 4 packages and changes 1. Known vulnerabilities in 1 of them: minimatch 3.1.2 (GHSA-f8q6-p94x-37v3)."},
		{"no database", vuln, false, "the local advisory database for npm is not installed.", "The upgrade adds 4 packages and changes 1. Not checked for known vulnerabilities: the local advisory database for npm is not installed."},
		// More advisories of a package than one check reads: never "no new
		// known vulnerabilities", and what the partial read found is named.
		{"too many advisories", vuln, false, NotCheckedTooMany([]string{"ejs"}, 100, vuln), "The upgrade adds 4 packages and changes 1. Not checked for known vulnerabilities: the local advisory database holds more than 100 advisories of ejs, and only the first 100 were read; known vulnerabilities found: minimatch 3.1.2 (GHSA-f8q6-p94x-37v3). Once the upgrade is in the project, scan it again: the dependency scan checks every advisory."},
	}
	for _, c := range cases {
		got := CheckBringsIn("package-lock.json", true, added, changed, false, c.vulnerable, c.checked, c.notChecked)
		if got.Words != c.want {
			t.Errorf("%s: %q", c.name, got.Words)
		}
		if !c.checked && len(got.Vulnerable) != 0 {
			t.Errorf("%s: a list from an unchecked database", c.name)
		}
	}
	if got := CheckBringsIn("package-lock.json", false, nil, nil, false, nil, false, ""); !strings.HasPrefix(got.Words, "Could not tell") {
		t.Errorf("unread: %q", got.Words)
	}
	// The other managers' files read too.
	for _, c := range []struct {
		m    Manager
		file string
		want Pkg
	}{
		{ManagerGo, "module x\n\ngo 1.22\n\nrequire golang.org/x/net v0.23.0\n", Pkg{Name: "golang.org/x/net", Version: "0.23.0"}},
		{ManagerUV, "version = 1\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n[[package]]\nname = \"Jinja2\"\nversion = \"3.1.6\"\n", Pkg{Name: "jinja2", Version: "3.1.6"}},
		{ManagerPip, "Jinja2==3.1.6 ; python_version >= '3.8'\n# a comment\nflask>=2\n", Pkg{Name: "jinja2", Version: "3.1.6"}},
	} {
		got, ok := LockPackages(c.m, []byte(c.file))
		if !ok || len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: %v %v", c.m, got, ok)
		}
	}
}
