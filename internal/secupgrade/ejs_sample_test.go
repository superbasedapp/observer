package secupgrade

import (
	"strings"
	"testing"
)

// The ejs 2.7.4 sample of examples/security/ejs-upgrade (its package.json
// and lock file, trimmed to what the planner reads) and the lock file npm
// writes after `npm install ejs@3.1.10` (the version that clears both of
// ejs's known advisories; 3.1.x needs jake and its own dependencies).
const (
	ejsSamplePackage = `{"name":"ejs-upgrade-sample","version":"1.0.0","private":true,"scripts":{"test":"node test.js"},"dependencies":{"ejs":"2.7.4"}}`
	ejsSampleLock    = `{"name":"ejs-upgrade-sample","lockfileVersion":3,"packages":{"":{"dependencies":{"ejs":"2.7.4"}},"node_modules/ejs":{"version":"2.7.4"}}}`
	ejsUpgradedLock  = `{"name":"ejs-upgrade-sample","lockfileVersion":3,"packages":{"":{"dependencies":{"ejs":"3.1.10"}},` +
		`"node_modules/ejs":{"version":"3.1.10"},"node_modules/jake":{"version":"10.9.2"},"node_modules/async":{"version":"3.2.6"},` +
		`"node_modules/chalk":{"version":"4.1.2"},"node_modules/filelist":{"version":"1.0.4"},"node_modules/minimatch":{"version":"5.1.6"},` +
		`"node_modules/brace-expansion":{"version":"2.0.1"},"node_modules/balanced-match":{"version":"1.0.2"}}}`
)

// TestEJSSamplePlan: the sample's trial changes ejs to 3.1.10 with the
// project's own test, the returned lock file no longer holds 2.7.4, and
// the brings-in check names the new packages.
func TestEJSSamplePlan(t *testing.T) {
	f := Finding{Ecosystem: "npm", Name: "ejs", Version: "2.7.4", Suggested: "3.1.10", Relationship: "direct", RelPath: "package-lock.json"}
	facts := FactsFrom(Listing{
		Paths: []string{"package.json", "package-lock.json", "test.js", ".gitignore"},
		Files: map[string][]byte{"package.json": []byte(ejsSamplePackage)},
	}, "")
	o := OfferFor(f, facts)
	if !o.Offered || o.Indirect || o.Manager != ManagerNPM {
		t.Fatalf("offer %+v", o)
	}
	p, err := PlanFor(f, facts, o)
	if err != nil {
		t.Fatal(err)
	}
	if p.Apply != "npm install --save-exact ejs@3.1.10" || !strings.Contains(p.Test, "test") || strings.Count(p.CommitMessage, MadeByLine) != 1 {
		t.Fatalf("plan %+v", p)
	}
	file := LockFile(p.Manager, f.RelPath)
	if c := CheckLock(f, p.Manager, file, []byte(ejsSampleLock)); !c.Known || !c.Holds {
		t.Fatalf("before: %+v", c)
	}
	if c := CheckLock(f, p.Manager, file, []byte(ejsUpgradedLock)); !c.Known || c.Holds {
		t.Fatalf("after: %+v", c)
	}
	before, ok1 := LockPackages(p.Manager, []byte(ejsSampleLock))
	after, ok2 := LockPackages(p.Manager, []byte(ejsUpgradedLock))
	added, changed, capped := NewVersions(before, after)
	if !ok1 || !ok2 || len(added) != 7 || len(changed) != 1 || capped {
		t.Fatalf("added %v changed %v", added, changed)
	}
	b := CheckBringsIn(file, true, added, changed, capped, nil, true, "")
	if b.Words != "The upgrade adds 7 packages and changes 1: no new known vulnerabilities." {
		t.Fatalf("brings in %q", b.Words)
	}
}
