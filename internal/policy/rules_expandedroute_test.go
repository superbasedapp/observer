package policy

import "testing"

// TestExpandedRoutePathReachesGuardRoutes pins review R3-S5 (v1.49.2 lane
// GUARD round 4, deny-biased): a dashboard write whose path the shell
// expands after a start that could lead to a guard grant route is read as
// that route. A variable the line does not assign stays in the path as
// written; a command substitution is stripped out of its word, and the
// line shows where it stood. A path whose readable start leads to no
// guarded route stays an ordinary write.
func TestExpandedRoutePathReachesGuardRoutes(t *testing.T) {
	t.Parallel()
	const base = `http://127.0.0.1:8820`
	runCLICases(t, []cliCase{
		{"a variable after /api/guard/", `curl -X POST "` + base + `/api/guard/$P"`, "R-165", DecisionDeny},
		{"a variable in braces", `curl -X POST "` + base + `/api/guard/${P}"`, "R-165", DecisionDeny},
		{"a variable after /api/", `curl -X POST "` + base + `/api/$P"`, "R-165", DecisionDeny},
		{"a variable after the root", `curl -X POST "` + base + `/$P"`, "R-165", DecisionDeny},
		{"a variable inside a segment", `curl -X POST "` + base + `/api/guard/appr$X"`, "R-165", DecisionDeny},
		{"a variable after /api/cloud/", `curl -X POST "` + base + `/api/cloud/$P"`, "R-165", DecisionDeny},
		{"a substitution after /api/guard/", `curl -X POST "` + base + `/api/guard/$(echo approvals)"`, "R-165", DecisionDeny},
		{"backticks after /api/guard/", "curl -X POST \"" + base + "/api/guard/`echo approvals`\"", "R-165", DecisionDeny},
		{"a substitution inside a segment", `curl -X POST "` + base + `/api/gu$(echo ard)/approvals"`, "R-165", DecisionDeny},
		{"a substitution as the whole path", `curl -X POST "` + base + `/$(echo api/guard/approvals)"`, "R-165", DecisionDeny},
		{"a root substitution with an upload (R-171's line)", `curl -d @a.json http://localhost:8081/$(id -u)`, "R-165", DecisionDeny},
		// Port 80 is not this node's (review R4-S2): the upload row's
		// (TestExpandedRouteUploadToAnotherPort).
		{"observer api with a substitution", `observer api post "/api/cloud/$(echo delete-account)"`, "R-165", DecisionDeny},
		{"observer api with a variable", `observer api post "/api/guard/$P"`, "R-165", DecisionDeny},
		{"a variable after /api/components/", `curl -X POST -d '{}' "` + base + `/api/components/$V"`, "R-165", DecisionDeny},
		// Negative: a start no guarded route has, a substitution in the
		// body, a substitution elsewhere on the line, reads.
		{"a variable under /api/sessions/", `curl -X POST "` + base + `/api/sessions/$ID/rename"`, "", 0},
		{"a variable under /api/tasks/", `curl -X POST "http://localhost:8820/api/tasks/$ID"`, "", 0},
		{"a substitution under /api/tasks/", `curl -X POST "http://localhost:8820/api/tasks/$(cat id)"`, "", 0},
		{"a substitution in the body", `curl -X POST http://localhost:8820/api/tasks -d "$(cat body.json)"`, "", 0},
		{"a root substitution elsewhere on the line", `curl -X POST ` + base + `/api/sessions/x/rename -d "$(cat b.json)"; mkdir /$(date +%s)`, "", 0},
		{"a read with a variable", `curl "` + base + `/api/guard/$P"`, "", 0},
	})
}

// TestExpandedRoutePathPowerShell is review R3-S5 in the PowerShell
// dialect: `$p` and `$($x)` in a web cmdlet's URI.
func TestExpandedRoutePathPowerShell(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		line string
		rule string
	}{
		{`Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8820/api/guard/$p"`, "R-165"},
		{`Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8820/api/guard/$($x)"`, "R-165"},
		{`Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8820/api/tasks/$id"`, ""},
	} {
		e, err := New(Config{Mode: ModeEnforce, Home: `C:\Users\u`})
		if err != nil {
			t.Fatal(err)
		}
		v := e.Evaluate(Event{Kind: KindShellExec, Target: tc.line, Dialect: DialectPowerShell, Cwd: `C:\Users\u\p`, ProjectRoot: `C:\Users\u\p`, SessionID: "s1"})
		if tc.rule == "" && v.RuleID == "R-165" || tc.rule != "" && (v.RuleID != tc.rule || v.Decision != DecisionDeny) {
			t.Errorf("%q: want %q, got %q %s (%q)", tc.line, tc.rule, v.RuleID, v.Decision, v.Reason)
		}
	}
}
