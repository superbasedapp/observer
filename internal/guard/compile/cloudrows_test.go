package compile_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/guard/compile"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// cloudNativeRows is the written-out set of the native R-165 entries for the
// person's Observer Cloud account and consent (v1.49.2 lane GUARD, PLN-1 and
// PLN-2, and the session relay's consent): the leading command and the native
// action. delete-account asks natively although the hook denies it, because
// a command prefix cannot tell its --local-only sign-out (an ask) from
// deleting the account. Per-session `observer cloud consent <session>` has no
// entry: a prefix cannot exempt `observer cloud consent list`.
var cloudNativeRows = []struct {
	cmd    string
	action string
}{
	{"observer cloud enable", compile.ActionDeny},
	{"observer cloud consent grant", compile.ActionDeny},
	{"observer cloud relay enable", compile.ActionDeny},
	{"observer cloud delete-account", compile.ActionAsk},
	{"observer cloud logout", compile.ActionAsk},
	{"observer cloud disable", compile.ActionAsk},
	{"observer cloud consent revoke", compile.ActionAsk},
	{"observer cloud relay disable", compile.ActionAsk},
}

// TestCloudRowsMatchPolicy pins the Observer Cloud entries of both native
// tables. Each dialect's R-165 row carries exactly cloudNativeRows among its
// `observer cloud` entries, so a cloud verb added to one table and not the
// other fails here; and for each, the hook's own verdict on the bare command
// is R-165 and never weaker than the native action (a native deny needs a
// hook deny, a native ask a hook ask or deny), so a native entry cannot stop
// a line the guard lets through.
func TestCloudRowsMatchPolicy(t *testing.T) {
	t.Parallel()
	format := map[compile.Dialect]func(string) string{
		compile.DialectClaudeCode: func(c string) string { return "Bash(" + c + ":*)" },
		compile.DialectOpenCode:   func(c string) string { return c + "*" },
	}
	for _, tgt := range implementedTargets(t) {
		f, ok := format[tgt.Dialect]
		if !ok {
			t.Fatalf("no entry format for dialect %s", tgt.Dialect)
		}
		var want []string
		for _, r := range cloudNativeRows {
			want = append(want, r.action+" "+f(r.cmd))
		}
		slices.Sort(want)
		var got []string
		for _, row := range tgt.Rows() {
			for _, e := range row.Entries {
				if !strings.Contains(e.Value, "observer cloud ") {
					continue
				}
				if row.RuleID != "R-165" {
					t.Errorf("%s: entry %q is under %s, want R-165", tgt.Dialect, e.Value, row.RuleID)
				}
				got = append(got, e.Action+" "+e.Value)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: observer cloud entries\n got %q\nwant %q", tgt.Dialect, got, want)
		}
	}

	e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range cloudNativeRows {
		v := e.Evaluate(policy.Event{Kind: policy.KindShellExec, Target: r.cmd, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s", Now: time.Now()})
		floor := policy.DecisionAsk
		if r.action == compile.ActionDeny {
			floor = policy.DecisionDeny
		}
		if v.RuleID != "R-165" || v.Decision < floor {
			t.Errorf("%q: the hook gives %s/%s, want R-165 at least %s (the native entry is %s)", r.cmd, v.RuleID, v.Decision, floor, r.action)
		}
	}
}
