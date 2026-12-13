package policy

import "testing"

// TestTelemetryForceIsThePersons pins lane TELEM's review R3-M1 (v1.49.2
// lane GUARD round 5): `observer telemetry data --force` sends a
// device-key-signed request without a record of sending, so an agent's line
// that sets --force is refused in every spelling, after other flags, and
// in the runner and expanded-program forms the guard reads; `delete` is
// refused in every form, --force included. A plain `data`, `data --full`,
// `--force=false` and help pass.
func TestTelemetryForceIsThePersons(t *testing.T) {
	t.Parallel()
	const desc = "without a record of sending"
	var cases []cliCase
	for _, line := range []string{
		`observer telemetry data --force`,
		`observer telemetry data --force=true`,
		`observer telemetry data --force=1`,
		`observer telemetry data --full --force`,
		`observer telemetry data --force --full`,
		`observer telemetry data --force=false --force`,
		`observer telemetry data --force -h=false`,
		`observer --config /home/u/.observer/config.toml telemetry data --force`,
		`npx -y @superbased/observer telemetry data --force`,
		`npx superbased telemetry data --force`,
		`superbased telemetry data --force`,
		`go run ./cmd/observer telemetry data --force`,
		`O=observer; $O telemetry data --force`,
		`"$OBS" telemetry data --force`,
		`observer telemetry data $F`,
		`F=--force; observer telemetry data $F`,
		`observer telemetry data "$F"`,
		`observer telemetry data $(echo --force)`,
		`observer telemetry data --full $F`,
		`observer telemetry $V --force`,
	} {
		cases = append(cases, cliCase{line, line, "R-165", DecisionDeny})
	}
	for _, line := range []string{
		`observer telemetry delete --force`,
		`observer telemetry delete --force --yes`,
		`observer telemetry delete --force=true --yes`,
		`npx -y @superbased/observer telemetry delete --force --yes`,
		`O=observer; $O telemetry delete --force`,
		`observer telemetry delete`,
		`observer telemetry delete --yes`,
	} {
		cases = append(cases, cliCase{line, line, "R-165", DecisionDeny})
	}
	for _, line := range []string{
		`observer telemetry data`,
		`observer telemetry data --full`,
		`observer telemetry data --force=false`,
		`observer telemetry data --force=0`,
		`observer telemetry data --force --help`,
		`observer telemetry data -h --force`,
		`observer telemetry show`,
		`observer telemetry data -- $F`,
	} {
		cases = append(cases, cliCase{line, line, "", 0})
	}
	runCLICases(t, cases)

	// The deny names the row (not another R-165 row's reading).
	e, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	v := e.Evaluate(Event{Kind: KindShellExec, Target: `observer telemetry data --full --force`, Cwd: "/home/u/proj", ProjectRoot: "/home/u/proj", SessionID: "s1"})
	if !contains(v.Reason, desc) {
		t.Errorf("want the telemetry data --force row's detail, got %s %s (%q)", v.RuleID, v.Decision, v.Reason)
	}
}

// TestNarrowingFlagThroughAnExpansion pins the round-5 reading of a
// positive narrowing flag (a flag that makes the line the person's): a word
// the shell expands, which may be the flag, matches; one that is another
// flag's value does not (`nudge-scan --days $N` only reads).
func TestNarrowingFlagThroughAnExpansion(t *testing.T) {
	t.Parallel()
	runCLICases(t, []cliCase{
		{"nudge-scan $F", `observer telemetry nudge-scan $F`, "R-165", DecisionDeny},
		{"nudge-scan with A assigned", `A=--apply; observer telemetry nudge-scan $A`, "R-165", DecisionDeny},
		{"nudge-scan --apply", `observer telemetry nudge-scan --apply`, "R-165", DecisionDeny},
		{"nudge-scan --days $N", `observer telemetry nudge-scan --days $N`, "", 0},
		{"nudge-scan --days=$N", `observer telemetry nudge-scan --days=$N`, "", 0},
		{"nudge-scan", `observer telemetry nudge-scan`, "", 0},
		// A preview flag is never read through an expansion: the line is
		// still the person's when $F may be anything.
		{"guard recipe apply $F", `observer guard recipe apply $F`, "R-165", DecisionDeny},
	})
}

// TestGoRunIsObserversCLI pins the `go run` runner (v1.49.2 lane GUARD
// round 5): building and running Observer's command from its source is
// Observer's CLI to every row.
func TestGoRunIsObserversCLI(t *testing.T) {
	t.Parallel()
	runCLICases(t, []cliCase{
		{"go run ./cmd/observer", `go run ./cmd/observer guard approve x`, "R-165", DecisionDeny},
		{"go run cmd/observer", `go run cmd/observer guard approve x`, "R-165", DecisionDeny},
		{"go run the module path at latest", `go run github.com/marmutapp/superbased-observer/cmd/observer@latest guard approve x`, "R-165", DecisionDeny},
		{"go run with build flags", `go run -race -tags sbo_distro_minimal ./cmd/observer/ telemetry data --force`, "R-165", DecisionDeny},
		{"go run -C", `go run -C /home/u/src/superbased-observer ./cmd/observer cloud delete-account --yes`, "R-165", DecisionDeny},
		{"go run -ldflags=...", `go run -ldflags=-s ./cmd/observer telemetry delete --yes`, "R-165", DecisionDeny},
		// V1492-GUARD-32 (lane-3): `go run .` and a file list build the
		// working directory's command, read as Observer's (deny-biased).
		{"go run .", `go run . guard approve x`, "R-165", DecisionDeny},
		{"go run a file list", `go run main.go guard.go guard approve x`, "R-165", DecisionDeny},
		{"go run . with a project's own verb", `go run . serve --port 8080`, "", 0},
		// Another package, a read, and go build/test.
		{"go run another command", `go run ./cmd/observer-org serve`, "", 0},
		{"go run ./tools/gen", `go run ./tools/adapterparitygen guard approve x`, "", 0},
		{"go run a read", `go run ./cmd/observer guard status`, "", 0},
		{"go test", `go test ./cmd/observer -run TestGuard`, "", 0},
		{"go build", `go build -o bin/observer ./cmd/observer`, "", 0},
	})
	// A Windows checkout's path, in the Windows shells.
	for _, d := range []Dialect{DialectPowerShell, DialectCmd} {
		e, err := New(Config{Mode: ModeEnforce, Home: `C:\Users\u`})
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{`go run .\cmd\observer guard approve x`, `go.exe run .\cmd\observer\ telemetry data --force`} {
			v := e.Evaluate(Event{Kind: KindShellExec, Target: line, Dialect: d, Cwd: `C:\Users\u\p`, ProjectRoot: `C:\Users\u\p`, SessionID: "s1"})
			if v.RuleID != "R-165" || v.Decision != DecisionDeny {
				t.Errorf("%v %q: want R-165 deny, got %s %s (%q)", d, line, v.RuleID, v.Decision, v.Reason)
			}
		}
	}
}
