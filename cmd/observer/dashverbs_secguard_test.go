package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDashVerbs_secguard runs every Security / Guard / Process / Routing /
// sandbox-refusal verb once against a stubbed daemon and pins what it sends.
func TestDashVerbs_secguard(t *testing.T) {
	type call struct{ method, path, body string }
	var got []call
	orig := dashCall
	t.Cleanup(func() { dashCall = orig })
	dashCall = func(_ context.Context, _ string, method, path string, body []byte) (dashResponse, error) {
		got = append(got, call{method, path, string(body)})
		return dashResponse{Status: 200, Body: []byte(`{"ok":true}`)}, nil
	}
	exitOf := func(err error) int {
		if err == nil {
			return 0
		}
		var ec exitErr
		if errors.As(err, &ec) {
			return int(ec)
		}
		return -1
	}
	cases := []struct {
		args []string
		want call
	}{
		{[]string{"security", "assess", "cancel", "r1", "--yes"}, call{"POST", "/api/security/assessments/cancel", `{"run":"r1"}`}},
		{[]string{"security", "assess", "delete-data", "r1", "--yes"}, call{"POST", "/api/security/assessments/delete-data", `{"run":"r1"}`}},
		{[]string{"security", "assess", "export", "r1", "--format", "md"}, call{"GET", "/api/security/assessments/export?format=md&run=r1", ""}},
		{[]string{"security", "assess", "fix-plan", "r1", "--item", "i2"}, call{"GET", "/api/security/assessments/fix?item=i2&run=r1", ""}},
		{[]string{"security", "assess", "fix", "r1", "--item", "i2", "--prompt-sha256", "ab", "--yes"}, call{"POST", "/api/security/assessments/fix", `{"item":"i2","prompt_sha256":"ab","run":"r1"}`}},
		{[]string{"security", "assess", "import", "r1"}, call{"POST", "/api/security/assessments/import", `{"run":"r1"}`}},
		{[]string{"security", "assess", "model", "r1"}, call{"GET", "/api/security/assessments/model?run=r1", ""}},
		{[]string{"security", "assess", "request", "pentest", "--project", "h1", "--prepare"}, call{"POST", "/api/security/assessments/request", `{"assessment":"pentest","prepare":true,"project_root_hash":"h1"}`}},
		{[]string{"security", "assess", "stop", "r1", "--yes"}, call{"POST", "/api/security/assessments/stop", `{"run":"r1"}`}},
		{[]string{"security", "assess", "validate", "r1", "--anyway"}, call{"POST", "/api/security/assessments/validate", `{"anyway":true,"run":"r1"}`}},
		{[]string{"security", "coverage"}, call{"GET", "/api/security/coverage", ""}},
		{[]string{"security", "finding-facets", "--severity", "high"}, call{"GET", "/api/security/findings/facets?severity=high", ""}},
		{[]string{"security", "finding-groups", "--by", "rule", "--limit", "5"}, call{"GET", "/api/security/findings/groups?by=rule&limit=5", ""}},
		{[]string{"security", "editor", "/src/app"}, call{"GET", "/api/security/editor?root=%2Fsrc%2Fapp", ""}},
		{[]string{"security", "org-notice"}, call{"GET", "/api/security/org-notice", ""}},
		{[]string{"security", "dast", "run", "h1", "http://127.0.0.1:3000", "--yes"}, call{"POST", "/api/security/dast/run", `{"project":"h1","url":"http://127.0.0.1:3000"}`}},
		{[]string{"security", "scan", "reach", "run", "-q", "project=h1"}, call{"POST", "/api/security/reach/go-source/run?project=h1", `{}`}},
		{[]string{"security", "scan", "history", "h1"}, call{"POST", "/api/security/scan-history", `{"project":"h1"}`}},
		{[]string{"security", "fix", "plan", "--finding", "f1"}, call{"GET", "/api/security/fix/plan?finding=f1", ""}},
		{[]string{"security", "fix", "launch", "--finding", "f1", "--tool", "claude-code", "--yes"}, call{"POST", "/api/security/fix/launch", `{"finding":"f1","tool":"claude-code"}`}},
		{[]string{"security", "fix", "attempts"}, call{"GET", "/api/security/fix/attempts", ""}},
		{[]string{"guard", "cloud", "show"}, call{"GET", "/api/guard/cloud", ""}},
		{[]string{"guard", "cloud", "set", "--reputation-enabled", "--yes"}, call{"PUT", "/api/guard/cloud", `{"reputation_enabled":true}`}},
		{[]string{"guard", "hook-probe", "claude-code", "--gate", "tool"}, call{"POST", "/api/guard/hook-probe", `{"gate":"tool","tool":"claude-code"}`}},
		{[]string{"guard", "policy", "show"}, call{"GET", "/api/guard/policy", ""}},
		{[]string{"guard", "policy", "set", "--content", "x=1", "--yes"}, call{"PUT", "/api/guard/policy", `{"content":"x=1"}`}},
		{[]string{"guard", "policy", "set-project", "/src/app", "--content", "x=1", "--yes"}, call{"PUT", "/api/guard/policy/project", `{"content":"x=1","project_root":"/src/app"}`}},
		{[]string{"guard", "policy", "backup", "show", "--layer", "trusted_project", "--project-root", "/a"}, call{"GET", "/api/guard/policy/backup?layer=trusted_project&project_root=%2Fa", ""}},
		{[]string{"guard", "policy", "backup", "restore", "--yes"}, call{"POST", "/api/guard/policy/backup", `{}`}},
		{[]string{"guard", "prompt", "detectors"}, call{"GET", "/api/guard/prompt/detectors", ""}},
		{[]string{"guard", "prompt", "judge"}, call{"GET", "/api/guard/prompt/judge", ""}},
		{[]string{"guard", "prompt", "probe", "--tool", "codex"}, call{"POST", "/api/guard/prompt/probe", `{"tool":"codex"}`}},
		{[]string{"process", "capture", "estimate", "-q", "interval=5s"}, call{"GET", "/api/process/capture/estimate?interval=5s", ""}},
		{[]string{"process", "capture", "enable", "--yes"}, call{"POST", "/api/process/enable-capture", `{}`}},
		{[]string{"process", "etw", "status"}, call{"GET", "/api/process/etw/status", ""}},
		{[]string{"process", "etw", "register", "--yes"}, call{"POST", "/api/process/etw/register", `{}`}},
		{[]string{"routing", "ledger", "--limit", "3"}, call{"GET", "/api/routing/apply/ledger?limit=3", ""}},
		{[]string{"routing", "revert", "--all", "--yes"}, call{"POST", "/api/routing/apply/revert", `{"all":true}`}},
		{[]string{"routing", "health"}, call{"GET", "/api/routing/health", ""}},
		{[]string{"routing", "tiers"}, call{"GET", "/api/routing/tiers", ""}},
		{[]string{"sandbox", "refusal-offers", "--run", "r9", "--limit", "2"}, call{"GET", "/api/sandbox/refusals/allow?limit=2&run_id=r9", ""}},
		{[]string{"sandbox", "refusal-allow", "--id", "7", "--yes"}, call{"PUT", "/api/sandbox/refusals/allow", `{"refusal_id":7}`}},
	}
	for _, tc := range cases {
		got = nil
		// security is inert by default in the managed edition; process,
		// routing and sandbox are off by default in the published editions
		// (editionVerbArgs).
		args, omitted := editionVerbArgs(t, tc.args)
		root := newRootCmd()
		root.SetArgs(args)
		root.SetOut(&strings.Builder{})
		root.SetErr(&strings.Builder{})
		e := exitOf(root.Execute())
		if omitted {
			checkOmittedVerb(t, tc.args, e, len(got))
			continue
		}
		if e != 0 {
			t.Errorf("%v: exit %d, want 0", tc.args, e)
			continue
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("%v: sent %v, want %v", tc.args, got, tc.want)
		}
	}
	// A destructive verb without --yes sends nothing and exits 2.
	got = nil
	root := newRootCmd()
	root.SetArgs([]string{"guard", "policy", "set", "--content", "x"})
	root.SetOut(&strings.Builder{})
	root.SetErr(&strings.Builder{})
	if e := exitOf(root.Execute()); e != 2 || len(got) != 0 {
		t.Errorf("guard policy set without --yes: exit %d, sent %v; want exit 2, nothing sent", e, got)
	}
}

// secAssessRunner runs one verb line against a stubbed daemon answering resp
// and returns what it sent, its stdout, its stderr and its exit code. The
// line runs with the security module selected where this edition leaves it
// inert by default (the managed one, editionVerbArgs); a build without the
// module has no assessment verbs to pin.
func secAssessRunner(t *testing.T, resp dashResponse, line ...string) (sent []string, stdout, stderr string, exit int) {
	t.Helper()
	requireCompiled(t, "security")
	args, _ := editionVerbArgs(t, line)
	orig := dashCall
	t.Cleanup(func() { dashCall = orig })
	dashCall = func(_ context.Context, _ string, method, path string, body []byte) (dashResponse, error) {
		sent = append(sent, method+" "+path+" "+string(body))
		return resp, nil
	}
	root := newRootCmd()
	var out, errb strings.Builder
	root.SetArgs(args)
	root.SetOut(&out)
	root.SetErr(&errb)
	if err := root.Execute(); err != nil {
		var ec exitErr
		if !errors.As(err, &ec) {
			t.Fatalf("%v: %v", args, err)
		}
		exit = int(ec)
	}
	return sent, out.String(), errb.String(), exit
}

// TestSecurityAssessVerbsGuards pins what the ten assessment verbs refuse
// before they send anything: a change that stops, deletes, withdraws or launches
// without --yes, and a run verb without its run, both exit 2 and send nothing.
func TestSecurityAssessVerbsGuards(t *testing.T) {
	ok := dashResponse{Status: 200, Body: []byte(`{"ok":true}`)}
	for _, line := range []string{
		"security assess cancel r1",
		"security assess delete-data r1",
		"security assess stop r1",
		"security assess second-pass r1",
		"security assess fix r1 --item i2 --prompt-sha256 ab",
	} {
		sent, _, stderr, exit := secAssessRunner(t, ok, strings.Fields(line)...)
		if exit != 2 || len(sent) != 0 || !strings.Contains(stderr, "--yes") {
			t.Errorf("%q without --yes: exit %d, sent %v, stderr %q; want exit 2, nothing sent, a --yes hint", line, exit, sent, stderr)
		}
	}
	for _, line := range []string{
		"security assess cancel --yes",
		"security assess delete-data --yes",
		"security assess stop --yes",
		"security assess second-pass --yes",
		"security assess fix --yes",
		"security assess export",
		"security assess fix-plan",
		"security assess import",
		"security assess model",
		"security assess validate",
		"security assess request",
	} {
		sent, _, _, exit := secAssessRunner(t, ok, strings.Fields(line)...)
		if exit != 2 || len(sent) != 0 {
			t.Errorf("%q without its run: exit %d, sent %v; want exit 2, nothing sent", line, exit, sent)
		}
	}
	// A blank run is not a run.
	if sent, _, _, exit := secAssessRunner(t, ok, "security", "assess", "stop", "  ", "--yes"); exit != 2 || len(sent) != 0 {
		t.Errorf("a blank run: exit %d, sent %v; want exit 2, nothing sent", exit, sent)
	}
	// A run id with path or query characters is escaped into the body, never
	// into the route: these verbs carry the run in a JSON body or one query value.
	sent, _, _, exit := secAssessRunner(t, ok, "security", "assess", "model", "r1&since=x#y")
	if exit != 0 || len(sent) != 1 || sent[0] != "GET /api/security/assessments/model?run=r1%26since%3Dx%23y " {
		t.Errorf("a run id with query characters: exit %d, sent %v", exit, sent)
	}
}

// TestSecurityAssessVerbsExitCodes pins the exit codes and where the answer
// goes: a refusal keeps the daemon's body on stdout and only the status on
// stderr (a finding's words must not reach a log), and a launch the daemon
// holds for a human is exit 6, not a success.
func TestSecurityAssessVerbsExitCodes(t *testing.T) {
	const body = `{"error":"the model holds the secret-finding-words","code":"not_validated"}`
	sent, stdout, stderr, exit := secAssessRunner(t, dashResponse{Status: 409, Body: []byte(body)}, "security", "assess", "import", "r1")
	if exit != 4 || len(sent) != 1 {
		t.Fatalf("a 409: exit %d, sent %v; want exit 4 (refused) after one call", exit, sent)
	}
	if !strings.Contains(stdout, "secret-finding-words") || strings.Contains(stderr, "secret-finding-words") || !strings.Contains(stderr, "HTTP 409") {
		t.Errorf("a 409: stdout %q, stderr %q; want the body on stdout, only the status on stderr", stdout, stderr)
	}
	// A text answer (an http.Error line) is kept byte for byte.
	_, stdout, _, exit = secAssessRunner(t, dashResponse{Status: 404, Body: []byte("unknown run\n")}, "security", "assess", "model", "nope")
	if exit != 3 || stdout != "unknown run\n" {
		t.Errorf("an unknown run: exit %d, stdout %q; want exit 3 (not found) and the text kept", exit, stdout)
	}

	held := dashResponse{Status: 202, Body: []byte(`{"code":"confirm_required","message":"an agent asked for this launch","pending":{"id":"pend-1"}}`)}
	_, stdout, stderr, exit = secAssessRunner(t, held, "security", "assess", "fix", "r1", "--item", "i2", "--prompt-sha256", "ab", "--yes")
	if exit != 6 || !strings.Contains(stdout, "pend-1") || !strings.Contains(stderr, "terminals confirm") || !strings.Contains(stderr, "nothing has started") {
		t.Errorf("a held fix: exit %d, stdout %q, stderr %q; want exit 6, the hold on stdout, how to confirm on stderr", exit, stdout, stderr)
	}
	// A held answer is never written to --output as if it were the download.
	out := filepath.Join(t.TempDir(), "held.json")
	_, _, _, exit = secAssessRunner(t, held, "security", "assess", "export", "r1", "--format", "json", "-o", out)
	if exit != 6 {
		t.Errorf("a held answer under --output: exit %d, want 6", exit)
	}
	if _, err := os.Stat(out); err == nil {
		t.Errorf("a held answer was written to --output")
	}
	// Any other 202 is a success.
	if _, _, _, exit = secAssessRunner(t, dashResponse{Status: 202, Body: []byte(`{"accepted":true}`)}, "security", "assess", "import", "r1"); exit != 0 {
		t.Errorf("a plain 202: exit %d, want 0", exit)
	}
	// A download goes to --output (owner-only) and its size to stderr, not its words.
	out = filepath.Join(t.TempDir(), "report.md")
	_, stdout, stderr, exit = secAssessRunner(t, dashResponse{Status: 200, Body: []byte("# threat model\nsecret-finding-words\n"), Type: "text/plain"}, "security", "assess", "export", "r1", "--format", "md", "-o", out)
	if exit != 0 || stdout != "" || strings.Contains(stderr, "secret-finding-words") {
		t.Errorf("an export to a file: exit %d, stdout %q, stderr %q; want exit 0 and the words only in the file", exit, stdout, stderr)
	}
	if b, err := os.ReadFile(out); err != nil || !strings.Contains(string(b), "secret-finding-words") {
		t.Errorf("the export file: %q, %v", b, err)
	}
	if fi, err := os.Stat(out); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the export file mode: %v, %v; want 0600", fi, err)
	}
}
