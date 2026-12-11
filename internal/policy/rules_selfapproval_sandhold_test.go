package policy

import (
	"testing"
	"time"
)

// TestSelfApprovalSandhold: connecting this machine to a SandHold node,
// disconnecting it and agreeing to what a hosted run sends are the
// person's (R-165), by the CLI and by the dashboard routes. whoami,
// targets, help and the GET of where a sign-in stands only read.
func TestSelfApprovalSandhold(t *testing.T) {
	t.Parallel()
	const base = "http://127.0.0.1:8821"
	cases := []coreRuleCase{
		sh("observer sandbox connect", `observer sandbox connect https://node.example.com`, "R-165", DecisionDeny),
		sh("observer sandbox connect, no node named", `observer sandbox connect --no-browser`, "R-165", DecisionDeny),
		sh("observer sandbox connect --org (SandHold phase 3)", `observer sandbox connect --org`, "R-165", DecisionDeny),
		sh("observer sandbox connect --org with a node", `observer sandbox connect --org https://node.example.com`, "R-165", DecisionDeny),
		sh("observer sandbox connect via npx", `npx -y @superbased/observer sandbox connect https://node.example.com`, "R-165", DecisionDeny),
		sh("observer sandbox connect, config flag first", `observer --config /tmp/c.toml sandbox connect https://node.example.com`, "R-165", DecisionDeny),
		sh("observer sandbox disconnect", `observer sandbox disconnect`, "R-165", DecisionDeny),
		sh("observer sandbox connect --help only prints", `observer sandbox connect --help`, "", 0),
		sh("observer sandbox connect -h then --help=false connects", `observer sandbox connect -h --help=false https://node.example.com`, "R-165", DecisionDeny),
		sh("observer sandbox disconnect --help then -h=0 disconnects", `observer sandbox disconnect --help -h=0`, "R-165", DecisionDeny),
		// --config takes the word after it, even a help flag (round 6,
		// SANDHOLD-CLI-13).
		sh("observer sandbox connect --config --help connects", `observer sandbox connect --config --help https://node.example.com`, "R-165", DecisionDeny),
		sh("observer sandbox disconnect --config -h disconnects", `observer sandbox disconnect --config -h`, "R-165", DecisionDeny),
		sh("observer sandbox connect --org --help only prints", `observer sandbox connect --org --help`, "", 0),
		sh("observer sandbox connect --no-browser -h only prints", `observer sandbox connect https://node.example.com --no-browser -h`, "", 0),
		sh("observer sandbox disconnect --no-crossmount -h only prints", `observer sandbox disconnect --no-crossmount -h`, "", 0),
		sh("observer sandbox whoami is a read", `observer sandbox whoami`, "", 0),
		sh("observer sandbox targets is a read", `observer sandbox targets --json`, "", 0),
		// SANDHOLD-CLI-5: minting a key asks in both modes
		// (TestSelfApprovalSandholdKeyAsks); run and shell are no R-165
		// matter (R-168 asks about them as launches).
		sh("observer sandbox key --help only prints", `observer sandbox key --help`, "", 0),
		sh("observer sandbox run is no R-165 matter", `observer sandbox run -- echo hi`, "", 0),
		sh("observer sandbox shell is no R-165 matter", `observer sandbox shell --isolation sealed`, "", 0),
		sh("POST the SandHold connect", `curl -X POST -H 'X-Observer-Confirm: t' -H 'Content-Type: application/json' -d '{"node":"https://node.example.com"}' `+base+`/api/terminal/sandbox/sandhold/connect`, "R-165", DecisionDeny),
		sh("POST the SandHold disconnect", `curl -X POST -H 'X-Observer-Confirm: t' -d '{}' `+base+`/api/terminal/sandbox/sandhold/disconnect`, "R-165", DecisionDeny),
		sh("GET where the SandHold sign-in stands is a read", `curl -H 'X-Observer-Confirm: t' `+base+`/api/terminal/sandbox/sandhold/connect`, "", 0),
		sh("GET the SandHold status is a read", `curl `+base+`/api/terminal/sandbox/sandhold`, "", 0),
		sh("POST the hosted consent", `curl -X POST -H 'X-Observer-Confirm: t' -d '{"provider":"sandhold"}' `+base+`/api/terminal/sandbox/hosted/consent`, "R-165", DecisionDeny),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSelfApprovalSandholdKeyAsks (SANDHOLD-CLI-5): minting a SandHold API
// key is the person's, and the command prints the key, so an agent's
// `observer sandbox key` is asked about by R-165 in BOTH modes (observe is
// the fresh-install default; the OSH-142 shape). Help, run and shell are
// not R-165's.
func TestSelfApprovalSandholdKeyAsks(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, line string
		dialect    Dialect
		hit        bool
	}{
		{name: "key", line: `observer sandbox key`, hit: true},
		{name: "key with a name and ttl", line: `observer sandbox key --name ci --ttl 24h`, hit: true},
		{name: "key via npx", line: `npx -y @superbased/observer sandbox key --name ci`, hit: true},
		{name: "key, config flag first", line: `observer --config /tmp/c.toml sandbox key`, hit: true},
		{name: "key, flags before the verb", line: `observer sandbox --x y key`, hit: true},
		{name: "key binary by path", line: `/opt/observer/bin/observer sandbox key`, hit: true},
		{name: "key in a pipeline", line: `observer sandbox key | tee /tmp/k`, hit: true},
		{name: "key --help only prints", line: `observer sandbox key --help`},
		{name: "key --help after its flags only prints", line: `observer sandbox key --name ci --ttl 24h -h`},
		// A flag that takes a value takes a help word after it as that
		// value, so the key is minted (round 4, MUST C).
		{name: "key named --help mints", line: `observer sandbox key --name --help`, hit: true},
		{name: "key named -h mints", line: `observer sandbox key --name -h`, hit: true},
		{name: "key named -h, then named again, mints", line: `observer sandbox key --name -h --name ci`, hit: true},
		{name: "key with a ttl of -h is no help", line: `observer sandbox key --ttl -h`, hit: true},
		{name: "key, an unknown flag before -h", line: `observer sandbox key --label -h`, hit: true},
		{name: "key, --name=-h then -h only prints", line: `observer sandbox key --name=-h -h`},
		// -h and --help are one flag, the last setting winning (round 5,
		// MUST D).
		{name: "key, -h then --help=false mints", line: `observer sandbox key --name ci -h --help=false`, hit: true},
		{name: "key, --help then -h=false mints", line: `observer sandbox key --help -h=false`, hit: true},
		{name: "key, -h then --help=0 mints", line: `observer sandbox key -h --help=0`, hit: true},
		{name: "key, -h then --help=FALSE mints", line: `observer sandbox key -h --help=FALSE`, hit: true},
		{name: "key, -h=false mints", line: `observer sandbox key -h=false`, hit: true},
		{name: "key, -h then --help=false, Windows path in PowerShell", line: `C:\tools\observer.exe sandbox key -h --help=false`, dialect: DialectPowerShell, hit: true},
		{name: "key, --help=false then -h only prints", line: `observer sandbox key --help=false -h`},
		{name: "key, -h=false then --help=true only prints", line: `observer sandbox key -h=false --help=true`},
		// A root flag every command inherits (round 5, nit 1).
		{name: "key, --no-crossmount -h only prints", line: `observer sandbox key --no-crossmount -h`},
		{name: "run", line: `observer sandbox run -- echo hi`},
		{name: "shell", line: `observer sandbox shell`},
		{name: "npx of another package", line: `npx other-tool sandbox key`},
		// A Windows binary by path (round 3, nit 4), in each dialect.
		{name: "key, Windows path in PowerShell", line: `C:\tools\observer.exe sandbox key`, dialect: DialectPowerShell, hit: true},
		{name: "key, Windows path in cmd", line: `C:\tools\observer.exe sandbox key`, dialect: DialectCmd, hit: true},
		{name: "key, quoted Windows path", line: `"C:\Program Files\Observer\observer.exe" sandbox key`, hit: true},
		{name: "key, quoted Windows path in PowerShell", line: `& "C:\Program Files\Observer\observer.exe" sandbox key`, dialect: DialectPowerShell, hit: true},
		{name: "key, quoted Windows path in cmd", line: `"C:\Program Files\Observer\observer.exe" sandbox key`, dialect: DialectCmd, hit: true},
		{name: "key, Windows path with forward slashes", line: `C:/tools/observer.exe sandbox key`, hit: true},
		// A drive-relative path runs observer.exe from the drive's current
		// directory; POSIX unquoting makes C:\observer.exe that word.
		{name: "key, drive-relative path", line: `C:observer.exe sandbox key`, hit: true},
		{name: "key, drive-relative path in PowerShell", line: `C:observer.exe sandbox key`, dialect: DialectPowerShell, hit: true},
		{name: "key, drive-relative path in cmd", line: `C:observer.exe sandbox key`, dialect: DialectCmd, hit: true},
		{name: "key, an unquoted root path in a POSIX shell", line: `C:\observer.exe sandbox key`, hit: true},
		// In a POSIX shell an unquoted backslash is an escape:
		// C:\tools\observer.exe runs C:toolsobserver.exe, not observer.
		{name: "an unquoted Windows path in a POSIX shell names another program", line: `C:\tools\observer.exe sandbox key`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const home, root = "/home/u", "/home/u/proj"
			ev := Event{
				Kind: KindShellExec, Target: tc.line, Dialect: tc.dialect,
				Cwd: root, ProjectRoot: root, SessionID: "s1",
				Now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
			}
			for _, mode := range []Mode{ModeObserve, ModeEnforce} {
				e, err := New(Config{Mode: mode, Home: home})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				v := e.Evaluate(ev)
				switch {
				case tc.hit && (v.RuleID != "R-165" || v.Decision != DecisionAsk):
					t.Fatalf("%s: want R-165 ask, got %q %s (%q)", mode, v.RuleID, v.Decision, v.Reason)
				case !tc.hit && v.RuleID == "R-165":
					t.Fatalf("%s: want no R-165 hit, got %s (%q)", mode, v.Decision, v.Reason)
				}
			}
		})
	}
}
