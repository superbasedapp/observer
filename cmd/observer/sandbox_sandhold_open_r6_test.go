//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"net/http"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestSandboxOpenHelpAsPage (v1.49.1 round 6, SANDHOLD-CLI-13): in
// `observer sandbox open --page --help --no-browser` the help flag is
// --page's value, so cobra prints no help and runs the command. The guard
// reads it through open's flags and stops it (R-165: flagged in observe,
// denied in enforce), and the command itself, run anyway, refuses /--help as
// a portal page before it asks the node for anything: no sign-in link is
// minted or printed. A real page still opens.
func TestSandboxOpenHelpAsPage(t *testing.T) {
	n, _ := sandholdOpenEnv(t)
	n.answer(t, "portal-handoff", http.StatusCreated, nil)
	run := func(args ...string) (string, error) {
		cmd := newSandboxOpenCmd()
		var out strings.Builder
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}
	for _, args := range [][]string{
		{"--page", "--help", "--no-browser"},
		{"--page", "-h", "--no-browser"},
		{"--page=--help", "--no-browser"},
		{"--page", "-h=1", "--no-browser"},
		{"--no-browser", "--page", "--help"},
	} {
		line := "observer sandbox open " + strings.Join(args, " ")
		for _, mode := range []policy.Mode{policy.ModeObserve, policy.ModeEnforce} {
			e, err := policy.New(policy.Config{Mode: mode, Home: "/home/u"})
			if err != nil {
				t.Fatal(err)
			}
			want := policy.DecisionDeny
			if mode == policy.ModeObserve {
				want = policy.DecisionFlag
			}
			v := e.Evaluate(policy.Event{Kind: policy.KindShellExec, Target: line, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
			if v.RuleID != "R-165" || v.Decision != want {
				t.Errorf("%s: %s: guard %s/%s, want R-165/%s", line, mode, v.RuleID, v.Decision, want)
			}
		}
		out, err := run(args...)
		if err == nil || !strings.Contains(err.Error(), "is not a portal page") {
			t.Errorf("%s: err %v, want the page refused\n%s", line, err, out)
		}
		if strings.Contains(out, "handoff?code=") || strings.Contains(out, sandholdTestHandoff) {
			t.Errorf("%s: printed a sign-in link: %q", line, out)
		}
		if calls, _ := n.seen(); len(calls) != 0 {
			t.Fatalf("%s: asked the node for a link: %v", line, calls)
		}
	}
	// A real page: the link is printed for the person to open.
	out, err := run("--page", "sandboxes", "--no-browser")
	if err != nil || !strings.Contains(out, "Open this in your browser: "+n.url+"/app/#/handoff?code=") {
		t.Fatalf("--page sandboxes: %v %q", err, out)
	}
	if _, bodies := n.seen(); len(bodies) != 1 || !strings.Contains(string(bodies[0]), `"next":"/sandboxes"`) {
		t.Fatalf("the real page was not asked for: %q", bodies)
	}
}
