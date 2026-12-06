package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/agentconfig"
)

// TestToolHomeVarsCoverTheWriters fails when a writer, detector or the
// agentconfig relocation table names a home variable that toolHomeVars
// neither pins nor notAToolHome excludes with a reason: a new tool home
// must join the pin table in the same change.
func TestToolHomeVarsCoverTheWriters(t *testing.T) {
	pinned := map[string]bool{}
	for _, v := range toolHomeVars {
		if pinned[v.name] {
			t.Errorf("toolHomeVars lists %s twice", v.name)
		}
		pinned[v.name] = true
	}
	for name := range notAToolHome {
		if pinned[name] {
			t.Errorf("%s is both pinned and excluded", name)
		}
	}

	// The source scan runs in tests/sourcescan (its HomeScanDirs and
	// HomeVarLiteral); its record names each home-shaped variable and the
	// first file that reads it.
	found := map[string]string{} // name -> first file
	for _, row := range scanRecord(t, "home-vars.tsv") {
		found[row[0]] = row[1]
	}
	for _, f := range agentconfig.Files() {
		for _, r := range agentconfig.RelocationsFor(f.ID) {
			if _, ok := found[r.Env]; !ok {
				found[r.Env] = "agentconfig relocation rule " + f.ID
			}
		}
	}
	if len(found) == 0 {
		t.Fatal("the source scan found no home variable at all; the scan dirs or the pattern are wrong")
	}

	names := make([]string, 0, len(found))
	for name := range found {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if pinned[name] {
			continue
		}
		if _, ok := notAToolHome[name]; ok {
			continue
		}
		t.Errorf("%s (read in %s) is a home-shaped variable the pin table does not cover: add it to toolHomeVars in testhomes_helpers_test.go, or to notAToolHome with the reason it is not a home", name, found[name])
	}
	// A pinned or excluded name nothing reads any more is stale.
	for _, v := range toolHomeVars {
		if _, ok := found[v.name]; !ok && v.name != "HOME" {
			t.Errorf("toolHomeVars pins %s, which no scanned source reads; drop it", v.name)
		}
	}
	for name := range notAToolHome {
		if _, ok := found[name]; !ok {
			t.Errorf("notAToolHome excludes %s, which no scanned source reads; drop it", name)
		}
	}
}

// TestPinToolHomesPinsEveryVariable: after pinToolHomes every profile root
// is under the test home and every tool home variable is unset, whatever
// the developer's shell had.
func TestPinToolHomesPinsEveryVariable(t *testing.T) {
	for _, v := range toolHomeVars {
		t.Setenv(v.name, filepath.Join(string(filepath.Separator), "real", "profile", v.name))
	}
	home := pinToolHomes(t)
	for _, v := range toolHomeVars {
		got, set := os.LookupEnv(v.name)
		switch v.action {
		case homeVarSet:
			if !set || !strings.HasPrefix(got, home) {
				t.Errorf("%s = %q (set %v), want a path under %s", v.name, got, set, home)
			}
		case homeVarClear:
			if set {
				t.Errorf("%s = %q, want unset", v.name, got)
			}
		}
	}
	if h, err := os.UserHomeDir(); err != nil || h != home {
		t.Errorf("os.UserHomeDir() = %q, %v; want %s", h, err, home)
	}
	if d, err := os.UserConfigDir(); err != nil || !strings.HasPrefix(d, home) {
		t.Errorf("os.UserConfigDir() = %q, %v; want a path under %s", d, err, home)
	}
}
