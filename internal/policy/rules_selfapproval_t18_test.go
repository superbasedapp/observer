package policy

import (
	"strings"
	"testing"
	"time"
)

// TestSelfApprovalT18TelemetryAndRescan pins the T18.3 rows of R-165: the CLI
// verbs whose dashboard twins refuse an AI agent (usage telemetry changes)
// and `guard rescan`, which persists new verdicts, are the developer's.
// Reads stay allowed.
func TestSelfApprovalT18TelemetryAndRescan(t *testing.T) {
	t.Parallel()
	cases := []coreRuleCase{
		sh("guard rescan", `observer guard rescan`, "R-165", DecisionDeny),
		sh("guard rescan through npx", `npx -y @superbased/observer guard rescan`, "R-165", DecisionDeny),
		sh("telemetry enable", `observer telemetry enable`, "R-165", DecisionDeny),
		sh("telemetry disable", `observer telemetry disable`, "R-165", DecisionDeny),
		sh("telemetry consent off", `observer telemetry consent off`, "R-165", DecisionDeny),
		sh("telemetry consent baseline behind X+=1 (F1)", `X+=1 observer telemetry consent baseline`, "R-165", DecisionDeny),
		sh("telemetry register", `observer telemetry register --code abc`, "R-165", DecisionDeny),
		sh("telemetry reset-id", `observer telemetry reset-id --yes`, "R-165", DecisionDeny),
		sh("telemetry delete", `observer telemetry delete --yes`, "R-165", DecisionDeny),
		sh("telemetry link join", `observer telemetry link join ABCD-1234`, "R-165", DecisionDeny),
		sh("telemetry nudge-scan --apply", `observer telemetry nudge-scan --apply`, "R-165", DecisionDeny),
		sh("telemetry nudge-scan report is a read", `observer telemetry nudge-scan --days 7`, "", 0),
		sh("telemetry show is a read", `observer telemetry show`, "", 0),
		sh("telemetry data is a read", `observer telemetry data`, "", 0),
		sh("guard status is a read", `observer guard status`, "", 0),
	}
	runCoreRuleCases(t, cases)
}

// TestSelfApprovalTelemetryRoutes pins the U149b rows: curl to the usage
// telemetry card's write routes is held like the CLI verbs above, so the
// route is no easier way to change the person's telemetry choice; the reads
// stay open and the nudge scan is a write only when it applies.
func TestSelfApprovalTelemetryRoutes(t *testing.T) {
	t.Parallel()
	post := `curl -X POST -H 'Content-Type: application/json' -H 'X-Observer-Confirm: t' http://127.0.0.1:8821/api/telemetry/`
	cases := []coreRuleCase{
		sh("POST enable", post+`enable -d '{}'`, "R-165", DecisionDeny),
		sh("POST disable", post+`disable -d '{}'`, "R-165", DecisionDeny),
		sh("POST consent", post+`consent -d '{"tier":"off"}'`, "R-165", DecisionDeny),
		sh("POST register", post+`register -d '{"code":"x"}'`, "R-165", DecisionDeny),
		sh("POST reset-id", post+`reset-id -d '{}'`, "R-165", DecisionDeny),
		sh("POST delete", post+`delete -d '{}'`, "R-165", DecisionDeny),
		sh("POST link join", post+`link/join -d '{"code":"x"}'`, "R-165", DecisionDeny),
		sh("POST link leave", post+`link/leave -d '{}'`, "R-165", DecisionDeny),
		sh("POST nudge-scan apply", post+`nudge-scan -d '{"apply":true}'`, "R-165", DecisionDeny),
		sh("POST nudge-scan report is a read", post+`nudge-scan -d '{"days":7}'`, "", 0),
		sh("GET settings is a read", `curl http://127.0.0.1:8821/api/telemetry/settings`, "", 0),
		sh("GET link is a read", `curl http://127.0.0.1:8821/api/telemetry/link`, "", 0),
		sh("POST view-token create", post+`view-token/create -d '{"scope":"group"}'`, "R-165", DecisionDeny),
		sh("POST view-token revoke", post+`view-token/revoke -d '{"all":true}'`, "R-165", DecisionDeny),
		sh("GET view-token is a read", `curl http://127.0.0.1:8821/api/telemetry/view-token`, "", 0),
		sh("CLI view-token create", `observer telemetry view-token create --group --open`, "R-165", DecisionDeny),
		sh("CLI view-token revoke", `observer telemetry view-token revoke --all`, "R-165", DecisionDeny),
		sh("python POSTs enable", `python3 -c "import urllib.request as u; u.urlopen(u.Request('http://127.0.0.1:8821/api/telemetry/enable', data=b'{}'))"`, "R-165", DecisionDeny),
	}
	runCoreRuleCases(t, cases)
}

// TestSelfApprovalT18DaemonOnlyVerbs pins the four CLI verbs whose daemon
// routes already refuse an AI agent (personOnly): sandbox key, sandbox oci
// devcontainer accept, cloud-session init and cloud-session remove. Every
// spelling is denied; --help stays open.
func TestSelfApprovalT18DaemonOnlyVerbs(t *testing.T) {
	t.Parallel()
	var cases []coreRuleCase
	for _, v := range []struct{ name, verb string }{
		{"devcontainer accept", "sandbox oci devcontainer accept"},
		{"cloud-session init", "cloud-session init"},
		{"cloud-session remove", "cloud-session remove"},
	} {
		first, rest := v.verb[:strings.IndexByte(v.verb, ' ')], v.verb[strings.IndexByte(v.verb, ' ')+1:]
		cases = append(
			cases,
			sh(v.name+" plain", "observer "+v.verb, "R-165", DecisionDeny),
			sh(v.name+" with flags", "observer "+v.verb+" --agent claude-code --repo . --ttl 1h --name x", "R-165", DecisionDeny),
			sh(v.name+" flags first", "observer --config /tmp/c.toml "+v.verb, "R-165", DecisionDeny),
			sh(v.name+" flag with value before the verb", "observer --config /tmp/c.toml "+first+" --repo . "+rest, "R-165", DecisionDeny),
			sh(v.name+" through npx", "npx -y @superbased/observer "+v.verb, "R-165", DecisionDeny),
			sh(v.name+" through npx flags first", "npx -y @superbased/observer --config /tmp/c.toml "+v.verb, "R-165", DecisionDeny),
			sh(v.name+" dry run still denied", "observer "+v.verb+" --dry-run", "R-165", DecisionDeny),
			sh(v.name+" help is open", "observer "+v.verb+" --help", "", 0),
			// A value flag takes the help word after it as its value (A5).
			sh(v.name+" a value flag takes --help", "observer "+v.verb+" --repo --help", "R-165", DecisionDeny),
		)
	}
	runCoreRuleCases(t, cases)

	// The fourth daemon-only verb, `sandbox key`, is credentialAskVerbs'
	// row: it asks in both modes (SANDHOLD-CLI-5), so the person can mint
	// the key from the agent's terminal; TestSelfApprovalSandholdKeyAsks
	// pins its spellings. A5 dropped this table's duplicate row, which
	// denied it.
	for _, line := range []string{
		"observer sandbox key",
		"observer sandbox key --name ci --ttl 1h",
		"observer --config /tmp/c.toml sandbox --repo . key",
		"npx -y @superbased/observer --config /tmp/c.toml sandbox key",
		"observer sandbox key --name --help",
	} {
		for _, mode := range []Mode{ModeObserve, ModeEnforce} {
			e, err := New(Config{Mode: mode, Home: "/home/u"})
			if err != nil {
				t.Fatal(err)
			}
			v := e.Evaluate(Event{Kind: KindShellExec, Target: line, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
			if v.RuleID != "R-165" || v.Decision != DecisionAsk {
				t.Errorf("%s %q: want R-165 ask, got %q %s (%q)", mode, line, v.RuleID, v.Decision, v.Reason)
			}
		}
	}
}

// TestSelfApprovalBoxAssessRows pins the box assessment's R-165 rows: each
// tick of the person's (--consent, --run-confirm, --dast-accept,
// --review-confirm), `box profiles --create`, `box install-nuclei` and the
// Create profiles route. Help is read through each verb's own flags
// (SEC-S3/SEC-S4): a help flag a value flag takes as its value is not help.
//
// A tick on the box itself is also an R-168 launch, which asks in both
// modes and wins over R-165's observe-mode flag (an integrity rule, so it
// cannot be turned off for the case); those lines are checked in enforce
// mode, where R-165's deny is the stricter verdict. TestAgentLaunchRuleR168
// pins the observe-mode ask.
func TestSelfApprovalBoxAssessRows(t *testing.T) {
	t.Parallel()
	const box = "observer security assess box"
	type boxCase struct {
		name, line string
		// tick: R-165 denies the line in enforce mode.
		tick bool
	}
	var boxCases []boxCase
	for _, f := range []string{"--consent", "--run-confirm", "--dast-accept", "--review-confirm"} {
		boxCases = append(boxCases,
			boxCase{f, box + " " + f, true},
			boxCase{f + "=true", box + " " + f + "=true", true},
			boxCase{f + " with steps", box + " --steps tests,dast --app-start 'npm start' --app-port 3000 " + f, true},
			boxCase{f + " through npx", "npx -y @superbased/observer security assess box " + f, true},
			boxCase{f + " flag first", "observer --config /tmp/c.toml security assess box " + f, true},
			boxCase{f + " a value flag takes --help", box + " --project --help " + f, true},
			boxCase{f + " a value flag takes -h", box + " " + f + " --review-model -h", true},
			boxCase{f + " help off is not help", box + " " + f + " -h --help=false", true},
			boxCase{f + " help", box + " " + f + " --help", false},
			boxCase{f + " help after a value", box + " --project x " + f + " -h", false},
			boxCase{f + "=false is not the tick", box + " " + f + "=false", false},
		)
	}
	for _, tc := range boxCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const home, root = "/home/u", "/home/u/proj"
			e, err := New(Config{Mode: ModeEnforce, Home: home})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			v := e.Evaluate(Event{
				Kind: KindShellExec, Target: tc.line, Cwd: root, ProjectRoot: root, SessionID: "s1",
				Now: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC),
			})
			switch {
			case tc.tick && (v.RuleID != "R-165" || v.Decision != DecisionDeny):
				t.Fatalf("enforce: want R-165 deny, got %q %s (%q)", v.RuleID, v.Decision, v.Reason)
			case !tc.tick && v.RuleID == "R-165":
				t.Fatalf("enforce: want no R-165 hit, got %s (%q)", v.Decision, v.Reason)
			}
		})
	}

	const profiles = box + " profiles"
	const nuclei = box + " install-nuclei"
	const route = "http://127.0.0.1:8821/api/security/assessments/box-profiles"
	runCoreRuleCases(t, []coreRuleCase{
		sh("profiles --create", profiles+" --create", "R-165", DecisionDeny),
		sh("profiles --create a review profile", profiles+" --create --review nvidia --sandbox row-1", "R-165", DecisionDeny),
		sh("profiles --create through npx", "npx -y @superbased/observer security assess box profiles --create", "R-165", DecisionDeny),
		sh("profiles --create, a value flag takes --help", profiles+" --create --review --help", "R-165", DecisionDeny),
		sh("profiles --create help", profiles+" --create --help", "", 0),
		sh("profiles --create help after a value", profiles+" --create --sandbox row-1 -h", "", 0),
		sh("profiles prints", profiles, "", 0),
		sh("profiles with a review prints", profiles+" --review nvidia", "", 0),
		sh("profiles --create=false prints", profiles+" --create=false", "", 0),
		sh("install-nuclei", nuclei+" --zip nuclei.zip", "R-165", DecisionDeny),
		sh("install-nuclei plain", nuclei, "R-165", DecisionDeny),
		sh("install-nuclei through npx", "npx -y @superbased/observer security assess box install-nuclei --zip=n.zip", "R-165", DecisionDeny),
		sh("install-nuclei, --zip takes --help", nuclei+" --zip --help", "R-165", DecisionDeny),
		sh("install-nuclei, --zip takes -h", nuclei+" --zip -h", "R-165", DecisionDeny),
		sh("install-nuclei help", nuclei+" --help", "", 0),
		sh("install-nuclei help after the zip", nuclei+" --zip n.zip -h", "", 0),
		sh("POST box-profiles", `curl -X POST -H 'Content-Type: application/json' -H 'X-Observer-Confirm: t' `+route+` -d '{}'`, "R-165", DecisionDeny),
		sh("POST box-profiles for a review profile", `curl `+route+` --json '{"review":"nvidia"}'`, "R-165", DecisionDeny),
		sh("observer api POST box-profiles", `observer api post /api/security/assessments/box-profiles --data '{"row":"r"}'`, "R-165", DecisionDeny),
		sh("GET box-profiles is no write", `curl `+route, "", 0),
	}, "R-165")
}

// TestSelfApprovalPersonOnlyTwinRoutes pins GRD-5: the daemon routes of the
// T18.3b verbs and the telemetry notice record refuse an AI agent's process
// (personOnly, the telemetry card's person wrapper), so an agent's request
// to them is R-165's too, in every client; the notice read stays open.
func TestSelfApprovalPersonOnlyTwinRoutes(t *testing.T) {
	t.Parallel()
	const host = "http://127.0.0.1:8821"
	var cases []coreRuleCase
	for _, r := range []struct{ name, path, body string }{
		{"sandhold key", "/api/terminal/sandbox/sandhold/key", `{"name":"ci"}`},
		{"devcontainer accept", "/api/terminal/sandbox/oci/devcontainer/accept", `{"repo":"."}`},
		{"cloud-session init", "/api/cloud-session/repo/init", `{"agent":"claude-code"}`},
		{"cloud-session remove", "/api/cloud-session/repo/remove", `{"agent":"claude-code"}`},
		{"telemetry notice shown", "/api/telemetry/notice/shown", `{"via":"dashboard"}`},
	} {
		cases = append(
			cases,
			sh(r.name+" curl", `curl -X POST -H 'Content-Type: application/json' -H 'X-Observer-Confirm: t' `+host+r.path+` -d '`+r.body+`'`, "R-165", DecisionDeny),
			sh(r.name+" curl --json", `curl `+host+r.path+` --json '`+r.body+`'`, "R-165", DecisionDeny),
			sh(r.name+" wget", `wget --post-data='`+r.body+`' `+host+r.path, "R-165", DecisionDeny),
			sh(r.name+" observer api", `observer api post `+r.path+` --data '`+r.body+`'`, "R-165", DecisionDeny),
		)
	}
	cases = append(cases, sh("GET notice is a read", `curl `+host+`/api/telemetry/notice`, "", 0))
	runCoreRuleCases(t, cases)
}
