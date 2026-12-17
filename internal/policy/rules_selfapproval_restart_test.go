package policy

import (
	"testing"
	"time"
)

// TestDaemonRestartAsks (L-495, 2026-12-15): restarting the Observer daemon
// is the person's to start, so an agent's `observer restart`, `observer
// service restart` and a write to the dashboard's restart route are asked
// about by R-165 in BOTH modes (the consentAskVerbs shape), typed directly,
// through a package runner or with a config flag first. --dry-run only
// prints the plan and passes, as do the route's GET (the status read) and
// unrelated programs that restart something else.
func TestDaemonRestartAsks(t *testing.T) {
	t.Parallel()
	const base = "http://127.0.0.1:8081"
	cases := []struct {
		name, line string
		hit        bool
	}{
		{name: "restart", line: `observer restart`, hit: true},
		{name: "restart --keep-routes", line: `observer restart --keep-routes`, hit: true},
		{name: "restart --when-idle --timeout 2m", line: `observer restart --when-idle --timeout 2m`, hit: true},
		{name: "restart, config flag first", line: `observer --config /tmp/c.toml restart`, hit: true},
		{name: "restart via npx", line: `npx @superbased/observer restart`, hit: true},
		{name: "restart via pipx", line: `pipx run superbased-observer restart`, hit: true},
		{name: "restart --dry-run=false still restarts", line: `observer restart --dry-run=false`, hit: true},
		{name: "service restart", line: `observer service restart`, hit: true},
		{name: "service restart --system", line: `observer service restart --system`, hit: true},
		{name: "curl POST the restart route", line: `curl -X POST -d '{}' ` + base + `/api/admin/restart`, hit: true},
		{name: "curl -d implies POST", line: `curl -d '{"keep_routes":true}' ` + base + `/api/admin/restart`, hit: true},
		{name: "observer api post", line: `observer api post /api/admin/restart`, hit: true},
		{name: "restart --dry-run prints only", line: `observer restart --dry-run`},
		{name: "service restart --dry-run prints only", line: `observer service restart --dry-run`},
		{name: "restart --help", line: `observer restart --help`},
		{name: "GET the restart status is a read", line: `curl ` + base + `/api/admin/restart`},
		{name: "systemctl restart of another unit", line: `systemctl restart nginx`},
		{name: "npx of another package", line: `npx other-tool restart`},
		{name: "a word in a message", line: `echo "observer restart"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const home, root = "/home/u", "/home/u/proj"
			ev := Event{
				Kind: KindShellExec, Target: tc.line,
				Cwd: root, ProjectRoot: root, SessionID: "s1",
				Now: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC),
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
