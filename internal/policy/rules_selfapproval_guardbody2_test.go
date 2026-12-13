package policy

import (
	"strings"
	"testing"
)

// TestSelfApprovalBodyExpansion (SELFAPPR-BODY-1 round 2, MUST-1): a body
// the shell expands before the client sends it is not the body as typed,
// so a decoded `"dry_run": true` in it does not allow the teardown, and a
// key it hides still counts. One hit and one near-miss per client.
func TestSelfApprovalBodyExpansion(t *testing.T) {
	t.Parallel()
	const teardown = "localhost:8820/api/components/teardown"
	const teardownURL = "http://127.0.0.1:8820/api/components/teardown"
	cases := []coreRuleCase{
		// The review's two HTTPie examples.
		sh("HTTPie here-string with a variable that adds dry_run false",
			`X='", "dry_run": false, "z": "'; http POST `+teardown+` <<< "{\"dry_run\": true, \"ids\": [\"security\"], \"n\": \"$X\"}"`,
			"R-165", DecisionDeny),
		sh("HTTPie heredoc with a substitution that adds dry_run false",
			"http POST "+teardown+" <<EOF\n{\"dry_run\": true, \"ids\": [\"security\"]$(printf ', \"dry_run\": false')}\nEOF",
			"R-165", DecisionDeny),
		sh("HTTPie heredoc with a backtick substitution",
			"http POST "+teardown+" <<EOF\n{\"dry_run\": true, \"ids\": [\"security\"]`printf x`}\nEOF",
			"R-165", DecisionDeny),
		sh("HTTPie heredoc dry run as written", "http POST "+teardown+" <<EOF\n{\"dry_run\": true, \"ids\": [\"security\"]}\nEOF", "", 0),
		sh("HTTPie here-string dry run as written", `http POST `+teardown+` <<< '{"dry_run": true, "ids": ["security"]}'`, "", 0),
		// A hidden key on a deny row.
		sh("HTTPie here-string hiding the ids key",
			`K=ids; http POST `+teardown+` <<< "{\"$K\": [\"security\"]}"`,
			"R-165", DecisionDeny),
		// The hooks teardown and the setup hooks undo share the exemption.
		sh("HTTPie hooks teardown with a variable",
			`http POST `+teardown+` <<< "{\"dry_run\": true, \"ids\": [\"integration.hooks\"], \"n\": \"$X\"}"`,
			"R-165", DecisionDeny),
		sh("HTTPie hooks teardown dry run as written", `http POST `+teardown+` <<< '{"dry_run": true, "ids": ["integration.hooks"]}'`, "", 0),
		sh("HTTPie setup hooks undo with a variable",
			`http POST localhost:8820/api/setup/hooks <<< "{\"tool\": \"claude-code\", \"undo\": true, \"dry_run\": true, \"n\": \"$X\"}"`,
			"R-165", DecisionDeny),
		sh("HTTPie setup hooks undo dry run as written", `http POST localhost:8820/api/setup/hooks <<< '{"tool": "claude-code", "undo": true, "dry_run": true}'`, "", 0),
		// curl -d in double quotes.
		sh("curl -d with a variable that adds dry_run false",
			`curl -X POST `+teardownURL+` -d "{\"dry_run\": true, \"ids\": [\"security\"], \"n\": \"$X\"}"`,
			"R-165", DecisionDeny),
		sh("curl -d with ${X}",
			`curl -X POST `+teardownURL+` -d "{\"dry_run\": true, \"ids\": [\"security\"]${X}}"`,
			"R-165", DecisionDeny),
		sh("curl -d with a substitution elsewhere in the unit",
			`curl -X POST `+teardownURL+` -H "X-A: $(id)" -d '{"dry_run": true, "ids": ["security"]}'`,
			"R-165", DecisionDeny),
		sh("curl -d dry run as written", `curl -X POST `+teardownURL+` -d '{"dry_run": true, "ids": ["security"]}'`, "", 0),
		sh("curl -d dry run in double quotes without an expansion", `curl -X POST `+teardownURL+` -d "{\"dry_run\": true, \"ids\": [\"security\"]}"`, "", 0),
		// PowerShell -Body in double quotes.
		ps("Invoke-RestMethod -Body with a variable",
			`Invoke-RestMethod -Method Post -Uri `+teardownURL+` -Body "{'dry_run': true, 'ids': ['security'], 'n': '$x'}"`,
			"R-165", DecisionDeny),
		ps("Invoke-RestMethod -Body dry run as written",
			`Invoke-RestMethod -Method Post -Uri `+teardownURL+` -Body '{"dry_run": true, "ids": ["security"]}'`,
			"", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSelfApprovalStdinSources (SELFAPPR-BODY-1 round 2, MUST-2 and S2):
// standard input HTTPie or xh reads as the body from a process
// substitution, a descriptor dup, `<>`, a line-level `exec <`, a group or
// a nested shell in a pipe; a heredoc on another descriptor is not the
// body.
func TestSelfApprovalStdinSources(t *testing.T) {
	t.Parallel()
	const editor = "localhost:8820/api/terminal/sandbox/config"
	cases := []coreRuleCase{
		sh("process substitution", `http PUT `+editor+` < <(cat evil.json)`, "R-165", DecisionDeny),
		sh("a descriptor dup onto stdin", `http PUT `+editor+` 3<evil.json <&3`, "R-165", DecisionDeny),
		sh("a read-write open of stdin", `http PUT `+editor+` <>evil.json`, "R-165", DecisionDeny),
		sh("a decoy heredoc on fd 3 beside a pipe", "cat evil.json | http PUT "+editor+" 3<<'EOF'\n{}\nEOF", "R-165", DecisionDeny),
		sh("a decoy heredoc on fd {fd} beside a pipe", "cat evil.json | http PUT "+editor+" {fd}<<'EOF'\n{}\nEOF", "R-165", DecisionDeny),
		sh("a file on fd 3 only", `http PUT `+editor+` 3<evil.json`, "", 0),
		sh("a dup of stdout", `http PUT `+editor+` 2>&1`, "", 0),
		sh("a heredoc on fd 0 without the app block", "http PUT "+editor+" 0<<'EOF'\n{\"home_mode\": \"tmpfs\"}\nEOF", "", 0),
		sh("a heredoc on fd 0 with the app block", "http PUT "+editor+" 0<<'EOF'\n{\"apps\": {\"backend\": \"sandhold\"}}\nEOF", "R-165", DecisionDeny),
		// Stdin set for the line or a group.
		sh("exec < on the line", `exec <evil.json; http PUT `+editor, "R-165", DecisionDeny),
		sh("exec 2> on the line", `exec 2>/dev/null; http PUT `+editor, "", 0),
		sh("a brace group in a pipe", `cat evil.json | { true; http PUT `+editor+`; }`, "R-165", DecisionDeny),
		sh("a brace group without a pipe", `{ true; http PUT `+editor+`; } 2>/dev/null`, "", 0),
		sh("a nested shell in a pipe", `cat evil.json | bash -c 'http PUT `+editor+`'`, "R-165", DecisionDeny),
		sh("a nested shell without a pipe", `bash -c 'http PUT `+editor+`'`, "", 0),
		sh("a loop in a pipe", `cat evil.json | while read -r l; do http PUT `+editor+`; done`, "R-165", DecisionDeny),
		sh("a subshell with a redirect", `(http PUT `+editor+`) < evil.json`, "R-165", DecisionDeny),
		sh("a pipe that ends before the client", `cat evil.json | wc -c; http PUT `+editor, "", 0),
		sh("--ignore-stdin in a piped group", `cat evil.json | { true; http --ignore-stdin PUT `+editor+`; }`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSelfApprovalSchemeLessHiddenURLs (SELFAPPR-BODY-1 round 2, MUST-3 and
// S4): a loopback URL the client takes from a variable, a config text or a
// splat without a scheme (curl and PowerShell add http://), or from a
// variable assigned on the line.
func TestSelfApprovalSchemeLessHiddenURLs(t *testing.T) {
	t.Parallel()
	cases := []coreRuleCase{
		// curl --expand-url filled from --variable.
		sh("--expand-url with a scheme-less variable",
			`curl -X PUT --expand-url '{{u}}' --variable u=127.0.0.1:8820/api/terminal/sandbox/config -d @evil.json`,
			"R-165", DecisionDeny),
		sh("--expand-url with a host-only variable",
			`curl -X PUT --expand-url 'http://{{h}}/api/config/keys' --variable h=127.0.0.1:8820 -d @p.json`,
			"R-165", DecisionDeny),
		sh("--expand-url with a function on the variable",
			`curl -X PUT --expand-url '{{u:trim}}' --variable 'u= 127.0.0.1:8820/api/config/keys' -d @p.json`,
			"R-165", DecisionDeny),
		sh("--expand-url to a remote host",
			`curl -X PUT --expand-url '{{u}}' --variable u=example.com/api/terminal/sandbox/config -d @evil.json`,
			"", 0),
		sh("--expand-url GET", `curl --expand-url '{{u}}' --variable u=127.0.0.1:8820/api/config/keys`, "", 0),
		// curl -K - from a heredoc.
		sh("-K heredoc with a scheme-less url",
			"curl -K - <<'EOF'\nurl = \"127.0.0.1:8820/api/config/keys\"\nrequest = PUT\ndata = \"@p.json\"\nEOF",
			"R-152", DecisionDeny),
		sh("-K heredoc with an abbreviated url key",
			"curl -K - <<'EOF'\nur = \"127.0.0.1:8820/api/config/keys\"\nrequest = PUT\ndata = \"@p.json\"\nEOF",
			"R-152", DecisionDeny),
		sh("-K heredoc to a remote host",
			"curl -K - <<'EOF'\nurl = \"example.com/api/config/keys\"\nrequest = PUT\ndata = \"@p.json\"\nEOF",
			"", 0),
		// PowerShell splat.
		ps("splat with a scheme-less Uri",
			`$p=@{Uri='127.0.0.1:8820/api/config/keys';Method='Put';InFile='p.json'}; Invoke-RestMethod @p`,
			"R-165", DecisionDeny),
		ps("splat to a remote host",
			`$p=@{Uri='example.com/api/config/keys';Method='Put';InFile='p.json'}; Invoke-RestMethod @p`,
			"", 0),
		// A URL in a variable assigned on the line (S4).
		sh("curl URL in a line variable",
			`U=http://127.0.0.1:8820/api/config/keys; curl -X PUT -d @x "$U"`,
			"R-165", DecisionDeny),
		sh("curl scheme-less URL in a line variable",
			`U=127.0.0.1:8820/api/config/keys; curl -X PUT -d @x "$U"`,
			"R-165", DecisionDeny),
		sh("curl URL in an exported line variable",
			`export U=http://127.0.0.1:8820/api/config/keys; curl -X PUT -d @x "${U}"`,
			"R-165", DecisionDeny),
		sh("curl line variable to a remote host",
			`U=https://example.com/api/config/keys; curl -X PUT -d @x "$U"`,
			"", 0),
		sh("curl line variable, GET", `U=http://127.0.0.1:8820/api/config/keys; curl "$U"`, "", 0),
		sh("curl host-only line variable",
			`H=127.0.0.1; curl -X PUT -d @x "http://$H:8820/api/config/keys"`,
			"R-165", DecisionDeny),
		sh("curl host-and-port line variable in braces",
			`U=127.0.0.1:8820; curl -X PUT -d @x "http://${U}/api/config/keys"`,
			"R-165", DecisionDeny),
		sh("curl scheme-less line variable under --resolve",
			`U=example.com/api/config/keys; curl --resolve example.com:80:127.0.0.1 -X PUT -d @x "$U"`,
			"R-165", DecisionDeny),
		sh("curl host-only line variable to a remote host",
			`H=example.com; curl -X PUT -d @x "http://$H:8820/api/config/keys"`,
			"", 0),
		// A host the line does not assign may be this machine's: the
		// literal route is read as on a loopback URL (v1.49.2 lane GUARD
		// round 5, review R4-S4, expandedHostRoutes).
		sh("curl variable the line does not assign",
			`curl -X PUT -d @x "http://$H:8820/api/config/keys"`,
			"R-165", DecisionDeny),
		ps("irm -Uri:$u inline",
			`$u = 'http://127.0.0.1:8820/api/config/keys'; Invoke-RestMethod -Method Put -InFile p.json -Uri:$u`,
			"R-165", DecisionDeny),
		ps("irm host-only variable",
			`$h = '127.0.0.1:8820'; Invoke-RestMethod -Method Put -InFile p.json -Uri "http://${h}/api/config/keys"`,
			"R-165", DecisionDeny),
		ps("irm URL in a line variable",
			`$u='http://127.0.0.1:8820/api/config/keys'; Invoke-RestMethod -Uri $u -Method Put -InFile p.json`,
			"R-165", DecisionDeny),
		ps("irm line variable to a remote host",
			`$u='https://example.com/api/config/keys'; Invoke-RestMethod -Uri $u -Method Put -InFile p.json`,
			"", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSelfApprovalHereStringLexing (SELFAPPR-BODY-1 round 2, S1): an
// unspaced `<<<word` is a here-string, not a heredoc whose body hides the
// next lines; a real heredoc still keeps its body out of the commands.
func TestSelfApprovalHereStringLexing(t *testing.T) {
	t.Parallel()
	const curl = `curl -X PUT -d @evil.json http://127.0.0.1:8820/api/config/keys`
	cases := []coreRuleCase{
		sh("unspaced here-string then a curl line", "true <<<EOF\n"+curl+"\nEOF", "R-165", DecisionDeny),
		sh("unspaced quoted here-string then a curl line", "true <<<'EOF'\n"+curl+"\nEOF", "R-165", DecisionDeny),
		sh("a heredoc holding a curl line", "true <<EOF\n"+curl+"\nEOF", "", 0),
		sh("a quoted heredoc holding a curl line", "cat <<'EOF'\n"+curl+"\nEOF", "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSelfApprovalClientConfigEnv (SELFAPPR-BODY-1 round 2, S3): curl or
// wget pointed at another config file by the unit's environment is read as
// -K or --config: a write whose body the guard cannot see.
func TestSelfApprovalClientConfigEnv(t *testing.T) {
	t.Parallel()
	const keys = "http://127.0.0.1:8820/api/config/keys"
	cases := []coreRuleCase{
		sh("CURL_HOME on curl", `CURL_HOME=/tmp/c curl `+keys, "R-152", DecisionDeny),
		sh("XDG_CONFIG_HOME through env", `env XDG_CONFIG_HOME=/tmp/c curl `+keys, "R-152", DecisionDeny),
		sh("HOME on curl", `HOME=/tmp/c curl -s `+keys, "R-152", DecisionDeny),
		sh("CURL_HOME with -q", `CURL_HOME=/tmp/c curl -q `+keys, "", 0),
		sh("another variable on curl", `FOO=1 curl `+keys, "", 0),
		sh("WGETRC on wget", `WGETRC=/tmp/w wget -qO- `+keys, "R-152", DecisionDeny),
		sh("another variable on wget", `FOO=1 wget -qO- `+keys, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSelfApprovalPSBodyPrefix (SELFAPPR-BODY-1 round 2, S5): PowerShell
// binds -B to -Body on the web cmdlets.
func TestSelfApprovalPSBodyPrefix(t *testing.T) {
	t.Parallel()
	const editor = "http://127.0.0.1:8820/api/terminal/sandbox/config"
	cases := []coreRuleCase{
		ps("-B with a variable", `Invoke-RestMethod -Method Put -Uri `+editor+` -B $b`, "R-165", DecisionDeny),
		ps("-B with the app block", `Invoke-WebRequest -Method Put -Uri `+editor+` -B '{"apps":{"backend":"sandhold"}}'`, "R-165", DecisionDeny),
		ps("-B without the app block", `Invoke-RestMethod -Method Put -Uri `+editor+` -B '{"home_mode":"tmpfs"}'`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSelfApprovalCurlAbbreviations (SELFAPPR-BODY-1 round 2, S6): curl up
// to 8.5.0 reads a unique prefix of a long option, in any case, as that
// option.
func TestSelfApprovalCurlAbbreviations(t *testing.T) {
	t.Parallel()
	const editor = "http://127.0.0.1:8820/api/terminal/sandbox/config"
	cases := []coreRuleCase{
		sh("--upload", `curl --upload evil.json `+editor, "R-165", DecisionDeny),
		sh("--conf", `curl --conf f `+editor, "R-152", DecisionDeny),
		sh("--DATA with the app block", `curl -X PUT --DATA '{"apps":{"backend":"sandhold"}}' `+editor, "R-165", DecisionDeny),
		sh("--data-r with the app block", `curl -X PUT --data-r '{"apps":{"backend":"sandhold"}}' `+editor, "R-165", DecisionDeny),
		sh("--data-r without the app block", `curl -X PUT --data-r '{"home_mode":"tmpfs"}' `+editor, "", 0),
		sh("--upload to a remote host", `curl --upload evil.json https://example.com/x`, "", 0),
		sh("--RES pinning the remote host to loopback", `curl -X PUT --RES example.com:80:127.0.0.1 -d '{"apps":{}}' http://example.com:80/api/terminal/sandbox/config`, "R-165", DecisionDeny),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSelfApprovalTemplatedPathReason: a curl URL path holding {{ is denied
// with or without --expand-url (curl reads {{ as a URL glob otherwise), and
// the reason says why instead of calling it a path that does not
// percent-decode; a path that does not decode keeps that reason.
func TestSelfApprovalTemplatedPathReason(t *testing.T) {
	t.Parallel()
	cases := []struct {
		line string
		want string
	}{
		{`curl -X PUT 'http://127.0.0.1:8820/api/{{p}}' -d '{}'`, "a path holding {{...}}, which curl fills from a variable or reads as a URL glob"},
		{`curl -X PUT --expand-url 'http://127.0.0.1:8820/api/{{p}}' -d '{}'`, "a path holding {{...}}, which curl fills from a variable or reads as a URL glob"},
		{`curl -X PUT 'http://127.0.0.1:8820/api/%zz' -d '{}'`, "a path that does not percent-decode"},
	}
	e, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, tc := range cases {
		v := e.Evaluate(Event{Kind: KindShellExec, Target: tc.line, Cwd: "/home/u/proj", ProjectRoot: "/home/u/proj"})
		if v.RuleID != "R-165" || v.Decision != DecisionDeny {
			t.Errorf("%q: got %s/%s, want R-165 deny", tc.line, v.RuleID, v.Decision)
			continue
		}
		if !strings.Contains(v.Reason, tc.want) {
			t.Errorf("%q: reason %q, want it to say %q", tc.line, v.Reason, tc.want)
		}
	}
}

// TestSandboxAllowRound2Sources: R-167 shares the body and URL reader, so
// the round-2 shapes reach its allow-list rows too.
func TestSandboxAllowRound2Sources(t *testing.T) {
	t.Parallel()
	const apply = "localhost:8820/api/sandbox/refusals/allow"
	cases := []coreRuleCase{
		// No METHOD: the stdin source alone makes HTTPie send a POST.
		sh("HTTPie from a process substitution", `http `+apply+` < <(cat body.json)`, "R-167", DecisionDeny),
		sh("HTTPie with a dup onto stdin", `http `+apply+` 3<body.json <&3`, "R-167", DecisionDeny),
		sh("HTTPie in a piped group", `cat body.json | { true; http `+apply+`; }`, "R-167", DecisionDeny),
		sh("HTTPie after exec <", `exec <body.json; http `+apply, "R-167", DecisionDeny),
		sh("HTTPie with no stdin is a GET", `http `+apply, "", 0),
		sh("HTTPie with fd 3 only is a GET", `http `+apply+` 3<body.json`, "", 0),
		sh("curl apply in a line variable", `U=127.0.0.1:8820/api/sandbox/refusals/allow; curl -X POST -d '{"refusal_id":7}' "$U"`, "R-167", DecisionDeny),
		sh("curl remote URL in a line variable", `U=https://example.com/api/sandbox/refusals/allow; curl -X POST -d '{"refusal_id":7}' "$U"`, "", 0),
		sh("curl with CURL_HOME", `CURL_HOME=/tmp/c curl http://127.0.0.1:8820/api/sandbox/refusals/allow`, "R-152", DecisionDeny),
		sh("curl --conf abbreviation", `curl --conf f http://127.0.0.1:8820/api/sandbox/refusals/allow`, "R-152", DecisionDeny),
	}
	runCoreRuleCases(t, cases, "R-167")
}

// TestLineVarURLs: an argument's variable references are filled from the
// line's real assignments, every value tried; a value is expanded once, at
// its assignment; a name the line does not assign is read as written and
// as unset (round 4, S-1), unless a query mark in front of it already
// ends the route; an expansion with blanks is also read as its fields
// (round 4, S-3); POSIX names are case-sensitive and PowerShell's are not.
func TestLineVarURLs(t *testing.T) {
	t.Parallel()
	cases := []struct {
		line string
		d    Dialect
		want []string
	}{
		{`H=a; curl "http://$H/x"`, DialectPosix, []string{"http://a/x"}},
		{`H=a; H=b; curl "http://${H}/x"`, DialectPosix, []string{"http://a/x", "http://b/x"}},
		{`export H='a'; curl "http://$H/x"`, DialectPosix, []string{"http://a/x"}},
		{`local -r H=a; curl "http://$H/x"`, DialectPosix, []string{"http://a/x"}},
		{`H=a; curl "http://$H:$P/x"`, DialectPosix, []string{"http://a:$P/x", "http://a:/x"}},
		{`curl "http://$H/x"`, DialectPosix, []string{"http:///x"}},
		{`H=a; curl http://b/x`, DialectPosix, nil},
		{`h=a; curl "http://$H/x"`, DialectPosix, []string{"http:///x"}},
		{
			`B=127.0.0.1; U=http://$B:8820; U=$U/api/x; curl -X PUT "$U"`, DialectPosix,
			[]string{"http://127.0.0.1:8820", "http://127.0.0.1:8820/api/x"},
		},
		{`for U in http://a/x http://b/y; do curl -X PUT $U; done`, DialectPosix, []string{"http://a/x", "http://b/y"}},
		{`curl "http://${U:-127.0.0.1}/x"`, DialectPosix, []string{"http://127.0.0.1/x"}},
		{`OPTS="$OPTS -s"; curl -X POST $OPTS https://x`, DialectPosix, []string{"$OPTS -s", "$OPTS", "-s", " -s"}},
		{`curl -d "q=1&U=127.0.0.1" "http://$U/x"`, DialectPosix, []string{"http:///x"}},
		{`curl "http://127.0.0.1:8820/x?a=$A&b=$B"`, DialectPosix, nil},
		{`curl "https://api.example.com/v1/items?limit=10&page=$PAGE"`, DialectPosix, nil},
		{`$u = 'http://a/x'; Invoke-RestMethod -Method Post -Uri $U`, DialectPowerShell, []string{"http://a/x"}},
		{`[string]$u='http://a/x'; Invoke-RestMethod -Method Post -Uri:$u`, DialectPowerShell, []string{"http://a/x"}},
	}
	for _, tc := range cases {
		cmd := bodyClientUnit(t, tc.line, tc.d)
		got, exhausted := lineVarURLs(cmd, false, lineVarsFor(cmd))
		if strings.Join(got, "|") != strings.Join(tc.want, "|") || exhausted {
			t.Errorf("%q: %q (exhausted %v), want %q", tc.line, got, exhausted, tc.want)
		}
	}
}
