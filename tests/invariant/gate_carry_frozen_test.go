package invariant

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The carried gate record's tooling rule (GATE-CARRY-1, review round 1
// finding 1): a carried record whose change B..H touches the gate's own
// tooling is refused, because the carried selection, its verifier and the
// affected rule run from H's own tree. The rule is fixed shell logic in two
// places, scripts/ci/gate-record.sh (base_verdict: build --base and check)
// and deploy/saas-ovh/ops/bin/lib-gatebase.sh (gate_base_check, which
// fetch-release.sh's step 4b and roll.sh's step 1 both run on the ops VM),
// and must be the same in both: one pattern, byte for byte.

var carryFrozenLine = regexp.MustCompile(`(?m)^\s*carry_frozen_re='([^']*)'\s*$`)

// TestGateRecordCarryFrozenPathsAgree pins the two scripts' pattern equal
// and checks what it matches.
func TestGateRecordCarryFrozenPathsAgree(t *testing.T) {
	root := repoRoot(t)
	files := []string{"scripts/ci/gate-record.sh", "deploy/saas-ovh/ops/bin/lib-gatebase.sh"}
	for _, f := range files {
		skipInPublicTree(t, root, f)
	}
	var pats []string
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
		if err != nil {
			t.Fatal(err)
		}
		m := carryFrozenLine.FindAllStringSubmatch(string(b), -1)
		if len(m) != 1 {
			t.Fatalf("%s: %d carry_frozen_re assignment(s), want exactly 1", f, len(m))
		}
		pats = append(pats, m[0][1])
	}
	if pats[0] != pats[1] {
		t.Fatalf("carry_frozen_re differs:\n  %s: %s\n  %s: %s", files[0], pats[0], files[1], pats[1])
	}
	// The pattern is an ERE both scripts hand to awk; RE2 reads this one
	// the same way.
	re := regexp.MustCompile(pats[0])
	for path, want := range map[string]bool{
		"tools/testrunner/carrysel.go":             true,
		"tools/testrunner/carry/carry.go":          true,
		"tools/gatedriver/reports/reports.go":      true,
		"scripts/ci/gate-commands.tsv":             true,
		"scripts/ci/cipkgs/precise.go":             true,
		"go.mod":                                   true,
		"go.sum":                                   true,
		"sdk/go/go.mod":                            true,
		"nested/module/go.sum":                     true,
		"go.work":                                  true,
		"go.work.sum":                              true,
		".golangci.yml":                            true,
		".golangci.yaml":                           true,
		"internal/store/store.go":                  false,
		"tools/testrunnerx/a.go":                   false,
		"docs/scripts/ci/x.md":                     false,
		"scripts/release.sh":                       false,
		"internal/x/go.mod.txt":                    false,
		"internal/x/foo_go.sum":                    false,
		"web/.golangci.yml":                        false,
		"deploy/saas-ovh/ops/bin/fetch-release.sh": false,
	} {
		if got := re.MatchString(path); got != want {
			t.Errorf("carry_frozen_re on %s: %v, want %v", path, got, want)
		}
	}
}

// TestGateRecordBaseCheckIsShared (Fable review of v1.47.0, finding 6): the
// two production readers of a carried record, fetch-release.sh and roll.sh,
// check its base with the one function lib-gatebase.sh defines; neither
// carries its own copy of the rule (the pattern or the tag lists), so the
// two cannot drift, and roll.sh never trusts a carried record on
// --base-unchecked alone.
func TestGateRecordBaseCheckIsShared(t *testing.T) {
	root := repoRoot(t)
	lib := "deploy/saas-ovh/ops/bin/lib-gatebase.sh"
	readers := []string{"deploy/saas-ovh/ops/bin/fetch-release.sh", "deploy/saas-ovh/roll.sh"}
	for _, f := range append([]string{lib}, readers...) {
		skipInPublicTree(t, root, f)
	}
	read := func(f string) string {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if !regexp.MustCompile(`(?m)^gate_base_check\(\) \{`).MatchString(read(lib)) {
		t.Fatalf("%s defines no gate_base_check", lib)
	}
	// Sourced by path (fetch-release.sh, beside it) or through the variable
	// roll.sh resolves it into (the repo layout or the ops VM's).
	sources := regexp.MustCompile(`(?m)^\s*\. .*(lib-gatebase\.sh|\$\{gblib:)`)
	calls := regexp.MustCompile(`(?m)^if ! gate_base_check `)
	for _, f := range readers {
		s := read(f)
		if !sources.MatchString(s) || !strings.Contains(s, "lib-gatebase.sh") {
			t.Errorf("%s does not source lib-gatebase.sh", f)
		}
		if !calls.MatchString(s) {
			t.Errorf("%s does not run gate_base_check on the record it read", f)
		}
		var code strings.Builder // the script without its comment lines
		for _, line := range strings.Split(s, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") {
				code.WriteString(line + "\n")
			}
		}
		for _, own := range []string{"carry_frozen_re=", "for-each-ref", "--base-record"} {
			if strings.Contains(code.String(), own) {
				t.Errorf("%s carries its own copy of the base rule (%q): use lib-gatebase.sh's gate_base_check", f, own)
			}
		}
	}
}
