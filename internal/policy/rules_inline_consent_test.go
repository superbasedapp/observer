package policy

import (
	"fmt"
	"testing"
	"time"
)

// TestInlineScriptConsentRoutesAsk pins review S1 (v1.49.2 lane GUARD round
// 3): an interpreter one-liner or inline script naming a consentAskRoutes
// path on this machine asks in both modes, as curl to the same route does;
// the account delete route stays the deny it is for curl with no narrowing
// (the script builds the body, which the guard does not run), and another
// route, another host or a path with no loopback host named passes.
func TestInlineScriptConsentRoutesAsk(t *testing.T) {
	t.Parallel()
	const py = `python3 -c "import urllib.request as u; u.urlopen(u.Request('http://127.0.0.1:8820%s', data=b'{}', method='POST'))"`
	ask := map[Mode]Decision{ModeObserve: DecisionAsk, ModeEnforce: DecisionAsk}
	deny := map[Mode]Decision{ModeObserve: DecisionFlag, ModeEnforce: DecisionDeny}
	cases := []struct {
		name, line string
		dialect    Dialect
		want       map[Mode]Decision // nil: no R-165
	}{
		{"python relay disable", fmt.Sprintf(py, "/api/cloud/relay/disable"), "", ask},
		{"python cloud disable", fmt.Sprintf(py, "/api/cloud/disable"), "", ask},
		{"python consent revoke", fmt.Sprintf(py, "/api/cloud/consent/revoke"), "", ask},
		{"python laptop relay", fmt.Sprintf(py, "/api/terminal/sandbox/orgshell/laptop-relay"), "", ask},
		{"node fetch logout", `node -e "fetch('http://localhost:8820/api/cloud/logout',{method:'POST'})"`, "", ask},
		{"python requests heredoc", "python3 - <<'PY'\nimport requests\nrequests.post('http://127.0.0.1:8820/api/cloud/consent/revoke', json={'grant_id':'g1'})\nPY", "", ask},
		{"pwsh WebClient logout", `[System.Net.WebClient]::new().UploadString('http://127.0.0.1:8820/api/cloud/logout', '{}')`, DialectPowerShell, ask},
		{"python delete-account stays the delete", fmt.Sprintf(py, "/api/cloud/delete-account"), "", deny},
		// Not a consent route, not loopback, or no loopback host named.
		{"python cloud status", fmt.Sprintf(py, "/api/cloud/status"), "", nil},
		{"python to a remote host", `python3 -c "import urllib.request as u; u.urlopen(u.Request('https://example.com/api/cloud/logout', data=b'{}'))"`, "", nil},
		{"a route path with no host", `python3 -c "print('/api/cloud/logout')"`, "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const root = "/home/u/proj"
			ev := Event{
				Kind: KindShellExec, Target: tc.line, Dialect: tc.dialect,
				Cwd: root, ProjectRoot: root, SessionID: "s1",
				Now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC),
			}
			for _, mode := range []Mode{ModeObserve, ModeEnforce} {
				e, err := New(Config{Mode: mode, Home: "/home/u"})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				v := e.Evaluate(ev)
				if tc.want == nil {
					if v.RuleID == "R-165" {
						t.Errorf("%s: want it to pass, got %s %s (%q)", mode, v.RuleID, v.Decision, v.Reason)
					}
					continue
				}
				if v.RuleID != "R-165" || v.Decision != tc.want[mode] {
					t.Errorf("%s: want R-165 %s, got %q %s (%q)", mode, tc.want[mode], v.RuleID, v.Decision, v.Reason)
				}
			}
		})
	}
}
