package policy

import (
	"slices"
	"testing"
)

// TestBuiltinAssignedNames pins builtinAssignRows and the forms around
// them (v1.49.1 node e2e F4, v1.49.2 lane GUARD): the names each builtin
// assigns, read the way bash reads its options, and the units that assign
// names the line does not show.
func TestBuiltinAssignedNames(t *testing.T) {
	t.Parallel()
	cases := []struct {
		line    string
		names   []string
		unknown bool
	}{
		{`read -r HOME`, []string{"HOME"}, false},
		{`read A B C`, []string{"A", "B", "C"}, false},
		{`read -r -- HOME`, []string{"HOME"}, false},
		{`read -a HOME`, []string{"HOME"}, false},
		{`read -raHOME`, []string{"HOME"}, false},
		{`read -p HOME x`, []string{"x"}, false},
		{`read -d HOME -t 5 x`, []string{"x"}, false},
		{`read -rp prompt X`, []string{"X"}, false},
		{`read`, nil, false},
		{`printf -v HOME /x`, []string{"HOME"}, false},
		{`printf -vHOME /x`, []string{"HOME"}, false},
		{`printf HOME`, nil, false},
		{`printf -v x %s HOME`, []string{"x"}, false},
		{`mapfile -t HOME`, []string{"HOME"}, false},
		{`readarray -t -C HOME x`, []string{"x"}, false},
		{`mapfile -O 1 -n 3 HOME`, []string{"HOME"}, false},
		{`getopts a: HOME`, []string{"HOME"}, false},
		{`getopts HOME x HOME`, []string{"x"}, false},
		{`let HOME=5 X+=1`, []string{"HOME", "X"}, false},
		{`let x=HOME`, []string{"x"}, false},
		{`declare -n r=HOME`, []string{"HOME"}, false},
		{`local -n r=HOME`, []string{"HOME"}, false},
		{`typeset -n r=x`, []string{"x"}, false},
		{`declare r=HOME`, nil, false},
		{`source /tmp/envfile`, nil, true},
		{`. /tmp/envfile`, nil, true},
		{`source`, nil, false},
		{`eval "$(cat /tmp/envfile)"`, nil, true},
		{`eval $X`, nil, true},
		{`eval ls`, nil, false},
		{`export $(cat /tmp/envfile)`, nil, true},
		{`export "$X"`, nil, true},
		{`declare -x $V=1`, nil, true},
		{`readonly $(cat f)`, nil, true},
		{`export PATH=$PATH:/x`, nil, false},
		{`export X=$(pwd)`, nil, false},
		{`ls HOME`, nil, false},
	}
	for _, tc := range cases {
		cmds := ParseCommand(tc.line, DialectPosix)
		if len(cmds) == 0 {
			t.Fatalf("%s: no unit", tc.line)
		}
		names, unknown := builtinAssignedNames(&cmds[0])
		if !slices.Equal(names, tc.names) && len(names)+len(tc.names) > 0 {
			t.Errorf("%s: names %q, want %q", tc.line, names, tc.names)
		}
		if (unknown != "") != tc.unknown {
			t.Errorf("%s: unknown %q, want %v", tc.line, unknown, tc.unknown)
		}
	}
	// Another dialect has none of these builtins.
	for _, c := range ParseCommand(`read HOME`, DialectPowerShell) {
		if n, u := builtinAssignedNames(&c); len(n) > 0 || u != "" {
			t.Errorf("PowerShell read: %q %q", n, u)
		}
	}
}

// TestOrgConsoleEnvThroughBuiltins pins R-116 over the F4 forms: a line that
// assigns one of orgConsoleEnvNames through a builtin, or assigns names it
// does not show, and runs an org-console verb.
func TestOrgConsoleEnvThroughBuiltins(t *testing.T) {
	t.Parallel()
	const verb = `observer org-console members get`
	cases := []coreRuleCase{
		sh("read HOME", `read -r HOME <<< /tmp/x; `+verb, "R-116", DecisionDeny),
		sh("read from a file", `IFS= read -r HOME < /tmp/f; `+verb, "R-116", DecisionDeny),
		sh("read -a", `read -raHOME <<< /tmp/x; `+verb, "R-116", DecisionDeny),
		sh("printf -v", `printf -v HOME /tmp/x; `+verb, "R-116", DecisionDeny),
		sh("printf -v attached", `printf -vHOME /tmp/x; `+verb, "R-116", DecisionDeny),
		sh("readarray", `readarray -t HOME < /tmp/f; `+verb, "R-116", DecisionDeny),
		sh("mapfile", `mapfile -t HOME < /tmp/f; `+verb, "R-116", DecisionDeny),
		sh("the audit's proxy and CA line", `read -r SSL_CERT_DIR <<< /tmp/cadir; export SSL_CERT_DIR; read -r HTTPS_PROXY <<< http://127.0.0.1:9; export HTTPS_PROXY; `+verb, "R-116", DecisionDeny),
		sh("lower-case proxy", `read -r https_proxy; `+verb, "R-116", DecisionDeny),
		sh("getopts", `getopts a: HOME; `+verb, "R-116", DecisionDeny),
		sh("let", `let HOME=5; `+verb, "R-116", DecisionDeny),
		sh("nameref", `declare -n r=HOME; r=/tmp/x; `+verb, "R-116", DecisionDeny),
		sh("source", `source /tmp/envfile; `+verb, "R-116", DecisionDeny),
		sh("dot", `. /tmp/envfile; `+verb, "R-116", DecisionDeny),
		sh("eval of a substitution", `eval "$(cat /tmp/envfile)"; `+verb, "R-116", DecisionDeny),
		sh("export of a substitution", `export $(cat /tmp/envfile); `+verb, "R-116", DecisionDeny),
		sh("export of a variable word", `export "$X"; `+verb, "R-116", DecisionDeny),
		sh("read in a loop", `while read -r HOME; do `+verb+`; done < /tmp/f`, "R-116", DecisionDeny),
		sh("read in bash -c", `bash -c 'read -r HOME <<< /x; `+verb+`'`, "R-116", DecisionDeny),
		sh("superbased after read", `read -r HOME <<< /x; superbased org-console members get`, "R-116", DecisionDeny),
		// Negative: another name, a builtin's option value, no org-console verb.
		sh("read REPLY", `read -r REPLY; `+verb, "", 0),
		sh("read -p takes HOME as the prompt", `read -p HOME x; `+verb, "", 0),
		sh("printf -v another name", `printf -v x '%s' HOME; `+verb, "", 0),
		sh("getopts optstring HOME", `getopts HOME x; `+verb, "", 0),
		sh("let reads HOME", `let x=HOME; `+verb, "", 0),
		sh("nameref to another name", `declare -n r=x; `+verb, "", 0),
		sh("export of a static name", `export PATH=$PATH:/x; `+verb, "", 0),
		sh("eval of static text", `eval ls; `+verb, "", 0),
		sh("source with no org-console verb", `source /tmp/envfile; observer guard status`, "", 0),
		sh("read HOME with no org-console verb", `read -r HOME; ls`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-116")
}
