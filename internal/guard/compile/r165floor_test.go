package compile_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/guard/compile"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// nativeCommand returns the command an entry of a dialect's shell rows
// names: Claude Code's `Bash(<cmd>:*)` and OpenCode's `<cmd>*`.
func nativeCommand(d compile.Dialect, value string) (string, bool) {
	switch d {
	case compile.DialectClaudeCode:
		if c, ok := strings.CutPrefix(value, "Bash("); ok {
			return strings.CutSuffix(c, ":*)")
		}
	case compile.DialectOpenCode:
		return strings.CutSuffix(value, "*")
	}
	return "", false
}

// TestEveryR165NativeEntryHasAHookFloor extends TestCloudRowsMatchPolicy's
// floor to every native R-165 entry (v1.49.2 lane GUARD round 3, review S3):
// each entry of each implemented dialect's R-165 row is a leading command,
// the two dialects carry the same commands with the same actions, and the
// hook's own verdict on the bare command is R-165 and never weaker than the
// native action (a native deny needs a hook deny, a native ask a hook ask or
// deny). So a native entry cannot stop a line the guard lets through, and a
// verb added to one native table and not the other fails here.
func TestEveryR165NativeEntryHasAHookFloor(t *testing.T) {
	t.Parallel()
	e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	per := map[compile.Dialect][]string{}
	for _, tgt := range implementedTargets(t) {
		for _, row := range tgt.Rows() {
			if row.RuleID != "R-165" {
				continue
			}
			for _, en := range row.Entries {
				cmd, ok := nativeCommand(tgt.Dialect, en.Value)
				if !ok || cmd == "" {
					t.Errorf("%s: R-165 entry %q is not a leading command", tgt.Dialect, en.Value)
					continue
				}
				per[tgt.Dialect] = append(per[tgt.Dialect], en.Action+" "+cmd)
				v := e.Evaluate(policy.Event{Kind: policy.KindShellExec, Target: cmd, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s", Now: time.Now()})
				floor := policy.DecisionAsk
				if en.Action == compile.ActionDeny {
					floor = policy.DecisionDeny
				}
				if v.RuleID != "R-165" || v.Decision < floor {
					t.Errorf("%s %q: the hook gives %s/%s, want R-165 at least %s (the native entry is %s)", tgt.Dialect, cmd, v.RuleID, v.Decision, floor, en.Action)
				}
			}
		}
	}
	if len(per) != 2 {
		t.Fatalf("R-165 rows in %d dialects, want 2", len(per))
	}
	cc, oc := per[compile.DialectClaudeCode], per[compile.DialectOpenCode]
	slices.Sort(cc)
	slices.Sort(oc)
	if !slices.Equal(cc, oc) {
		t.Errorf("the native R-165 rows differ:\nclaude-code %q\nopencode    %q", cc, oc)
	}
	if len(cc) < 30 {
		t.Errorf("claude-code R-165 has %d entries, want the full table", len(cc))
	}
}
