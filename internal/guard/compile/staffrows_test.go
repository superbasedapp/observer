package compile_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/guard/compile"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestStaffAndOrgConsoleRowsMatchPolicy pins the R-115 rows of both native
// tables to the guard's staff console verbs (v1.49.2 lane GUARD, S-FORKREV
// 3.10): one deny entry per policy.ObserverCloudStaffGuardedVerbs path, no
// more, so a staff write verb added to the guard and not to the native
// tables (or the other way round) fails here. The R-116 rows carry the org
// console's sign-in.
func TestStaffAndOrgConsoleRowsMatchPolicy(t *testing.T) {
	t.Parallel()
	var staff []string
	for _, p := range policy.ObserverCloudStaffGuardedVerbs() {
		staff = append(staff, "observer-cloud "+strings.Join(p, " "))
	}
	slices.Sort(staff)
	format := map[compile.Dialect]func(string) string{
		compile.DialectClaudeCode: func(c string) string { return "Bash(" + c + ":*)" },
		compile.DialectOpenCode:   func(c string) string { return c + "*" },
	}
	for _, tgt := range implementedTargets(t) {
		f, ok := format[tgt.Dialect]
		if !ok {
			t.Fatalf("no entry format for dialect %s", tgt.Dialect)
		}
		var want115 []string
		for _, c := range staff {
			want115 = append(want115, f(c))
		}
		for _, row := range tgt.Rows() {
			if row.RuleID != "R-115" && row.RuleID != "R-116" {
				continue
			}
			var got []string
			for _, e := range row.Entries {
				if e.Action != compile.ActionDeny {
					t.Errorf("%s %s: entry %q is %s, want deny", tgt.Dialect, row.RuleID, e.Value, e.Action)
				}
				got = append(got, e.Value)
			}
			slices.Sort(got)
			switch row.RuleID {
			case "R-115":
				if !slices.Equal(got, want115) {
					t.Errorf("%s R-115: entries %q, want %q", tgt.Dialect, got, want115)
				}
			case "R-116":
				if want := []string{f("observer org-console login")}; !slices.Equal(got, want) {
					t.Errorf("%s R-116: entries %q, want %q", tgt.Dialect, got, want)
				}
			}
		}
	}
}
