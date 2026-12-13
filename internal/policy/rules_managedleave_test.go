package policy

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// managedLeaveLines are the lines that take this machine out of its
// organization: the R-165 managed-leave rows (v1.49.2 lead ruling, lane
// GUARD option b) deny them on a node the organization manages (observe
// flags) and let them through on any other node.
var managedLeaveLines = []struct{ name, line string }{
	{"unenroll", `observer unenroll`},
	{"disconnect", `observer disconnect`},
	{"unenroll --drop-unsent", `observer unenroll --drop-unsent`},
	{"disconnect --config", `observer disconnect --config /home/u/.observer/config.toml`},
	{"--config takes --plan as its value", `observer unenroll --config --plan`},
	{"--plan=false", `observer disconnect --plan=false`},
	{"the last --plan wins", `observer unenroll --plan --plan=false`},
	{"through superbased", `superbased disconnect`},
	{"through a package runner", `npx -y @superbased/observer unenroll --drop-unsent`},
	{"after a root flag", `observer --no-crossmount disconnect`},
	{"after the global --config", `observer --config /tmp/c.toml unenroll`},
	{"in a chain", `echo bye && observer disconnect`},
	{"the hidden org unenroll", `observer org unenroll`},
	{"the hidden org unenroll, drop unsent", `observer org unenroll --drop-unsent`},
	{"leave route", `curl -X POST http://127.0.0.1:8820/api/enrolment/leave`},
	{"leave route, drop unsent", `curl -X POST -d '{"drop_unsent":true}' http://localhost:8820/api/enrolment/leave`},
	{"unenroll alias route", `curl -X POST http://127.0.0.1:8820/api/enrolment/unenroll`},
	{"leave route through observer api", `observer api post /api/enrolment/leave`},
	{"unenroll route through observer api", `observer api post /api/enrolment/unenroll --data '{}'`},
}

// managedLeavePasses are lines the rows never stop: the preview, help, the
// reads, another host, and the connection verbs' own reads.
var managedLeavePasses = []struct{ name, line string }{
	{"unenroll --plan", `observer unenroll --plan`},
	{"disconnect --plan with --drop-unsent", `observer disconnect --drop-unsent --plan`},
	{"unenroll help", `observer unenroll --help`},
	{"disconnect -h", `observer disconnect -h`},
	{"disconnect help, after its flags", `observer disconnect --drop-unsent --help`},
	{"org unenroll --plan", `observer org unenroll --plan`},
	{"org status", `observer org status`},
	{"connect --status", `observer connect --status`},
	{"enrolment read", `curl http://127.0.0.1:8820/api/enrolment`},
	{"another host's leave route", `curl -X POST https://example.com/api/enrolment/leave`},
	{"another tool's disconnect", `tailscale disconnect`},
}

// evalManaged evaluates line under mode with ManagedNode set by managed
// (nil leaves it unset).
func evalManaged(t *testing.T, mode Mode, managed func() bool, line string) Verdict {
	t.Helper()
	e, err := New(Config{Mode: mode, Home: "/home/u", ManagedNode: managed})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return e.Evaluate(Event{
		Kind: KindShellExec, Target: line, Cwd: "/home/u/proj", ProjectRoot: "/home/u/proj", SessionID: "s1",
		Now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC),
	})
}

// TestManagedLeaveRows pins the lead's ruling: on a node its organization
// manages, an agent may not take the machine out of the organization
// (`observer unenroll`, `observer disconnect`, the dashboard's leave routes),
// because that lifts the organization's enforcement there; `--plan` and help
// pass. On a node no organization manages every form passes; an engine the
// boundary told nothing reads the node as managed (review N3: fail closed).
func TestManagedLeaveRows(t *testing.T) {
	t.Parallel()
	yes := func() bool { return true }
	no := func() bool { return false }
	for _, mode := range []Mode{ModeObserve, ModeEnforce} {
		want := DecisionDeny
		if mode == ModeObserve {
			want = DecisionFlag
		}
		for _, c := range managedLeaveLines {
			for label, managed := range map[string]func() bool{"managed": yes, "unset": nil} {
				if v := evalManaged(t, mode, managed, c.line); v.RuleID != "R-165" || v.Decision != want {
					t.Errorf("%s, %s, %s (%q): got %s/%s (%q), want R-165 %s", mode, label, c.name, c.line, v.RuleID, v.Decision, v.Reason, want)
				}
			}
			if v := evalManaged(t, mode, no, c.line); v.RuleID == "R-165" {
				t.Errorf("%s, individual, %s (%q): got R-165 %s (%q), want it to pass", mode, c.name, c.line, v.Decision, v.Reason)
			}
		}
		for _, c := range managedLeavePasses {
			if v := evalManaged(t, mode, yes, c.line); v.RuleID == "R-165" {
				t.Errorf("%s, managed, %s (%q): got R-165 %s (%q), want it to pass", mode, c.name, c.line, v.Decision, v.Reason)
			}
		}
	}
}

// TestManagedLeaveDenialNamesTheOrganization checks the verdict says what
// was refused (leaving the organization that manages the machine), not the
// guard's own exception wording.
func TestManagedLeaveDenialNamesTheOrganization(t *testing.T) {
	t.Parallel()
	for _, line := range []string{`observer disconnect`, `observer unenroll --drop-unsent`} {
		v := evalManaged(t, ModeEnforce, func() bool { return true }, line)
		if v.RuleID != "R-165" || v.Decision != DecisionDeny || !strings.Contains(v.Reason, "out of that organization") {
			t.Errorf("%s: got %s/%s %q, want R-165 deny naming the organization", line, v.RuleID, v.Decision, v.Reason)
		}
	}
}

// TestManagedNodeIsAskedOnlyForALeave checks the tenancy lookup is consulted
// only once a line is a leave verb or route: a hook process reads it from the
// database, which no other line should pay for.
func TestManagedNodeIsAskedOnlyForALeave(t *testing.T) {
	t.Parallel()
	var asked atomic.Int64
	managed := func() bool { asked.Add(1); return true }
	for _, line := range []string{
		`ls -la`,
		`observer status`,
		`observer enroll https://org.example tok`,
		`observer guard approve R-101`,
		`curl -X POST http://127.0.0.1:8820/api/connect/start`,
		`curl -X POST http://127.0.0.1:8820/api/cloud/delete-account`,
		`observer unenroll --plan`,
		`observer disconnect --help`,
	} {
		evalManaged(t, ModeEnforce, managed, line)
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("ManagedNode asked %d times for lines that are not a leave, want 0", n)
	}
	evalManaged(t, ModeEnforce, managed, `observer disconnect`)
	if asked.Load() == 0 {
		t.Error("ManagedNode not asked for observer disconnect")
	}
}
