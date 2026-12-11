package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestDashVerbs_terminal runs every T10b terminal-family verb once against a
// stubbed daemon and pins the request it sends (method, path with query,
// JSON body), plus the --yes refusal of a destructive verb.
func TestDashVerbs_terminal(t *testing.T) {
	type call struct{ method, path, body string }
	var got []call
	orig := dashCall
	t.Cleanup(func() { dashCall = orig })
	// `sandbox hosted` refuses while no hosted driver is selected (the same
	// gate its routes apply); the request shape is what this test pins. A
	// build without the sandbox module has no such gate.
	hostedActiveForTest(t, true)
	dashCall = func(_ context.Context, _ string, method, path string, body []byte) (dashResponse, error) {
		got = append(got, call{method, path, string(body)})
		return dashResponse{Status: 200, Body: []byte(`{"ok":true}`)}, nil
	}
	run := func(args ...string) int {
		root := newRootCmd()
		root.SetArgs(args)
		root.SetOut(&strings.Builder{})
		root.SetErr(&strings.Builder{})
		err := root.Execute()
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
		{[]string{"terminals", "status", "h1"}, call{"GET", "/api/terminal/h1/status", ""}},
		{[]string{"terminals", "attachable"}, call{"GET", "/api/attach/sessions", ""}},
		{[]string{"terminals", "models", "--tool", "codex"}, call{"GET", "/api/terminal/launch/models?tool=codex", ""}},
		{[]string{"terminals", "project-policy", "--dir", "/p"}, call{"GET", "/api/terminal/project-policy?dir=%2Fp", ""}},
		{[]string{"terminals", "first-launch", "show"}, call{"GET", "/api/terminal/first-launch", ""}},
		{[]string{"terminals", "first-launch", "consent", "codex", "--folder", "/p", "--yes"}, call{"POST", "/api/terminal/first-launch", `{"folder":"/p","tool":"codex"}`}},
		{[]string{"terminals", "installs", "list"}, call{"GET", "/api/terminal/installs", ""}},
		{[]string{"terminals", "installs", "forget", "codex", "--record-id", "4", "--yes"}, call{"POST", "/api/terminal/installs/forget", `{"record_id":4,"tool":"codex"}`}},
		{[]string{"terminals", "limits", "set", "--max-concurrent", "3", "--yes"}, call{"POST", "/api/terminal/limits", `{"max_concurrent":3}`}},
		{[]string{"terminals", "policy", "show"}, call{"GET", "/api/terminal/policy", ""}},
		{[]string{"terminals", "policy", "set", "--data", `{"allow_shell":true}`, "--yes"}, call{"PUT", "/api/terminal/policy", `{"allow_shell":true}`}},
		{[]string{"terminals", "tool-paths", "list"}, call{"GET", "/api/launch/tool-paths", ""}},
		{[]string{"terminals", "tool-paths", "set", "codex", "/bin/codex", "--yes"}, call{"PUT", "/api/launch/tool-paths", `{"path":"/bin/codex","tool":"codex"}`}},
		{[]string{"terminals", "project", "show", "tok"}, call{"GET", "/api/terminal/project/tok", ""}},
		{[]string{"terminals", "project", "files", "tok", "--path", "src"}, call{"GET", "/api/terminal/project/tok/files?path=src", ""}},
		{[]string{"terminals", "project", "file", "tok", "--path", "a.go"}, call{"GET", "/api/terminal/project/tok/file?path=a.go", ""}},
		{[]string{"terminals", "project", "git", "tok"}, call{"GET", "/api/terminal/project/tok/git", ""}},
		{[]string{"terminals", "ssh-profiles", "list"}, call{"GET", "/api/terminal/ssh/profiles", ""}},
		{[]string{"terminals", "ssh-profiles", "set", "--data", `{"profiles":[]}`, "--yes"}, call{"PUT", "/api/terminal/ssh/profiles", `{"profiles":[]}`}},
		{[]string{"terminals", "ssh-profiles", "test", "box", "--host", "h", "--port", "22"}, call{"POST", "/api/terminal/ssh/profiles/test", `{"host":"h","name":"box","port":22}`}},
		{[]string{"sandbox", "config", "show"}, call{"GET", "/api/terminal/sandbox/config", ""}},
		{[]string{"sandbox", "config", "set", "--data", `{"enabled":true}`, "--yes"}, call{"PUT", "/api/terminal/sandbox/config", `{"enabled":true}`}},
		{[]string{"sandbox", "install-versions", "--tool", "codex"}, call{"GET", "/api/terminal/sandbox/install-versions?tool=codex", ""}},
		{[]string{"sandbox", "strace", "show"}, call{"GET", "/api/terminal/sandbox/ptrace-seize", ""}},
		{[]string{"sandbox", "strace", "set", "--enabled=false", "--yes"}, call{"POST", "/api/terminal/sandbox/ptrace-seize", `{"enabled":false}`}},
		{[]string{"sandbox", "readopt-end", "r1", "--yes"}, call{"POST", "/api/terminal/sandbox/readopt/end", `{"run":"r1"}`}},
		{[]string{"sandbox", "hosted", "workspace", "--dir", "/w"}, call{"GET", "/api/terminal/sandbox/hosted/workspace?dir=%2Fw", ""}},
		{[]string{"sandbox", "hosted", "key-source", "codex", "env", "--on", "--yes"}, call{"POST", "/api/terminal/sandbox/hosted/key-sources", `{"on":true,"source":"env","tool":"codex"}`}},
		{[]string{"sandbox", "returns", "list"}, call{"GET", "/api/terminal/sandbox/returns", ""}},
		{[]string{"sandbox", "returns", "diff", "r1"}, call{"GET", "/api/terminal/sandbox/returns/diff?run=r1", ""}},
		{[]string{"sandbox", "returns", "branch", "r1", "--yes"}, call{"POST", "/api/terminal/sandbox/returns/branch", `{"run":"r1"}`}},
		{[]string{"sandbox", "returns", "remove-diff", "r1", "--yes"}, call{"POST", "/api/terminal/sandbox/returns/remove-diff", `{"run":"r1"}`}},
		{[]string{"sandbox", "returns", "remove-copy", "c1", "--yes"}, call{"POST", "/api/terminal/sandbox/returns/remove-copy", `{"run":"c1"}`}},
		{[]string{"sandbox", "returns", "remove-safe-copies", "--yes"}, call{"POST", "/api/terminal/sandbox/returns/remove-safe-copies", `{}`}},
		{[]string{"sandbox", "sandhold", "plan"}, call{"GET", "/api/terminal/sandbox/sandhold/plan", ""}},
		{[]string{"sandbox", "sandhold", "connect-cancel", "--yes"}, call{"POST", "/api/terminal/sandbox/sandhold/connect/cancel", `{}`}},
		{[]string{"sandbox", "sandhold", "use-undo", "fp", "--yes"}, call{"POST", "/api/terminal/sandbox/sandhold/use/undo", `{"fingerprint":"fp"}`}},
		{[]string{"setup", "browser", "status"}, call{"GET", "/api/setup/browser", ""}},
		{[]string{"setup", "browser", "install", "--dry-run", "--yes"}, call{"POST", "/api/setup/browser", `{"dry_run":true}`}},
		{[]string{"setup", "login-start", "status"}, call{"GET", "/api/setup/login-start", ""}},
		{[]string{"setup", "login-start", "set", "remove", "--yes"}, call{"POST", "/api/setup/login-start", `{"action":"remove"}`}},
		{[]string{"setup", "windows-homes", "list"}, call{"GET", "/api/setup/windows-homes", ""}},
		{[]string{"setup", "windows-homes", "apply", "claude-code", "/mnt/c/Users/u", "--dry-run", "--yes"}, call{"POST", "/api/setup/windows-homes/apply", `{"dry_run":true,"home":"/mnt/c/Users/u","target":"claude-code"}`}},
		{[]string{"health", "failures"}, call{"GET", "/api/health/failures", ""}},
		{[]string{"update", "terminal", "show"}, call{"GET", "/api/health/update-terminal", ""}},
		{[]string{"update", "terminal", "open", "--yes"}, call{"POST", "/api/health/update-terminal", `{}`}},
		{[]string{"update", "auto-apply", "show"}, call{"GET", "/api/update/auto-apply", ""}},
		{[]string{"update", "auto-apply", "set", "--auto-apply", "--yes"}, call{"PUT", "/api/update/auto-apply", `{"auto_apply":true}`}},
		{[]string{"update", "extension-version", "--version", "1.2.3"}, call{"POST", "/api/update/extension-version", `{"version":"1.2.3"}`}},
	}
	for _, tc := range cases {
		got = nil
		// terminals and the sandbox are off by default in the managed
		// edition, the sandbox in the developer one (editionVerbArgs).
		args, omitted := editionVerbArgs(t, tc.args)
		e := run(args...)
		if omitted {
			checkOmittedVerb(t, tc.args, e, len(got))
			continue
		}
		if e != 0 {
			t.Errorf("%v: exit %d, want 0", tc.args, e)
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("%v: sent %v, want %v", tc.args, got, tc.want)
		}
	}
	// A destructive verb without --yes sends nothing and exits 2.
	got = nil
	line := []string{"sandbox", "returns", "remove-copy", "c1"}
	args, omitted := editionVerbArgs(t, line)
	e := run(args...)
	switch {
	case omitted:
		checkOmittedVerb(t, line, e, len(got))
	case e != 2 || len(got) != 0:
		t.Errorf("remove-copy without --yes: exit %d, sent %v; want exit 2, nothing sent", e, got)
	}
}
