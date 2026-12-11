package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// dashRPCall is one request a remoteproj verb sent.
type dashRPCall struct{ method, path, body string }

// TestDashVerbs_remoteproj runs every remote access, projects, session
// drawer and sessions calendar verb (dashverbs_remoteproj.go) once and pins
// the request it sends; a Destructive verb without --yes exits 2 unsent.
func TestDashVerbs_remoteproj(t *testing.T) {
	var got []dashRPCall
	orig := dashCall
	t.Cleanup(func() { dashCall = orig })
	dashCall = func(_ context.Context, _ string, method, path string, body []byte) (dashResponse, error) {
		got = append(got, dashRPCall{method, path, string(body)})
		return dashResponse{Status: 200, Body: []byte(`{"ok":true}`)}, nil
	}
	run := func(args []string) error {
		root := newRootCmd()
		root.SetArgs(args)
		root.SetOut(&strings.Builder{})
		root.SetErr(&strings.Builder{})
		return root.Execute()
	}
	cases := []struct {
		args []string
		want dashRPCall
	}{
		{args: []string{"remote", "add-device", "--yes"}, want: dashRPCall{"POST", "/api/remote/add-device", `{}`}},
		{args: []string{"remote", "allow-terminal", "--allow=false", "--yes"}, want: dashRPCall{"POST", "/api/remote/allow-terminal", `{"allow_terminal":false}`}},
		{args: []string{"remote", "allow-terminal-view", "--allow", "--yes"}, want: dashRPCall{"POST", "/api/remote/allow-terminal-view", `{"allow_terminal_view":true}`}},
		{args: []string{"remote", "allow-takeover", "--allow", "--yes"}, want: dashRPCall{"POST", "/api/remote/allow-remote-takeover", `{"allow_remote_terminal_takeover":true}`}},
		{args: []string{"remote", "revoke-standing-on-takeover", "--revoke", "--yes"}, want: dashRPCall{"POST", "/api/remote/standing-revoke-on-takeover", `{"revoke_standing_on_takeover":true}`}},
		{args: []string{"remote", "standing-terminal", "status"}, want: dashRPCall{"GET", "/api/remote/standing-terminal", ``}},
		{args: []string{"remote", "standing-terminal", "mint", "--yes"}, want: dashRPCall{"POST", "/api/remote/standing-terminal/mint", `{}`}},
		{args: []string{"remote", "standing-terminal", "revoke", "--yes"}, want: dashRPCall{"POST", "/api/remote/standing-terminal/revoke", `{}`}},
		{args: []string{"remote", "tailscale", "status"}, want: dashRPCall{"GET", "/api/remote/tailscale/status", ``}},
		{args: []string{"remote", "tailscale", "serve", "--yes"}, want: dashRPCall{"POST", "/api/remote/tailscale/serve", `{}`}},
		{args: []string{"remote", "tailscale", "operator-grant", "--yes"}, want: dashRPCall{"POST", "/api/remote/tailscale/operator-grant", `{}`}},
		{args: []string{"remote", "tailscale", "login", "--yes"}, want: dashRPCall{"POST", "/api/remote/tailscale/login", `{}`}},
		{args: []string{"remote", "tailscale", "install", "--yes"}, want: dashRPCall{"POST", "/api/remote/tailscale/install", `{}`}},
		{args: []string{"projects", "list"}, want: dashRPCall{"GET", "/api/projects", ``}},
		{args: []string{"projects", "commits", "7", "--limit", "5"}, want: dashRPCall{"GET", "/api/project/7/commits?limit=5", ``}},
		{args: []string{"projects", "prompts", "7"}, want: dashRPCall{"GET", "/api/project/7/prompts", ``}},
		{args: []string{"projects", "grade", "7", "42", "--tier", "local"}, want: dashRPCall{"POST", "/api/project/7/prompts/42/grade", `{"tier":"local"}`}},
		{args: []string{"projects", "cost", "7", "--by", "model"}, want: dashRPCall{"GET", "/api/project/7/cost?by=model", ``}},
		{args: []string{"projects", "cloud", "7"}, want: dashRPCall{"GET", "/api/project/7/cloud", ``}},
		{args: []string{"projects", "skills", "7"}, want: dashRPCall{"GET", "/api/project/7/skills", ``}},
		{args: []string{"projects", "quality", "7"}, want: dashRPCall{"GET", "/api/project/7/quality", ``}},
		{args: []string{"projects", "commit-scan", "7"}, want: dashRPCall{"POST", "/api/project/7/commit-scan", `{}`}},
		{args: []string{"sessions", "calendar", "--days", "30", "--tool", "codex"}, want: dashRPCall{"GET", "/api/sessions/calendar?days=30&tool=codex", ``}},
		{args: []string{"session", "show", "s1"}, want: dashRPCall{"GET", "/api/session/s1", ``}},
		{args: []string{"session", "messages", "s1", "--tail", "20"}, want: dashRPCall{"GET", "/api/session/s1/messages?tail=20", ``}},
		{args: []string{"session", "cache", "s1"}, want: dashRPCall{"GET", "/api/session/s1/cache", ``}},
		{args: []string{"session", "cache-forecast", "s1", "--model", "m"}, want: dashRPCall{"GET", "/api/session/s1/cache/forecast?model=m", ``}},
		{args: []string{"session", "loc", "s1"}, want: dashRPCall{"GET", "/api/session/s1/loc", ``}},
		{args: []string{"session", "commits", "s1"}, want: dashRPCall{"GET", "/api/session/s1/commits", ``}},
		{args: []string{"session", "delivery", "s1"}, want: dashRPCall{"GET", "/api/session/s1/delivery", ``}},
		{args: []string{"session", "subagents", "s1"}, want: dashRPCall{"GET", "/api/session/s1/subagents", ``}},
		{args: []string{"session", "mcp-calls", "s1"}, want: dashRPCall{"GET", "/api/session/s1/mcp-calls", ``}},
		{args: []string{"session", "raw-events", "s1"}, want: dashRPCall{"GET", "/api/session/s1/raw-events", ``}},
		{args: []string{"session", "predict", "s1"}, want: dashRPCall{"GET", "/api/session/s1/predict", ``}},
		{args: []string{"session", "tasks", "s1"}, want: dashRPCall{"GET", "/api/session/s1/tasks", ``}},
		{args: []string{"session", "org-intel", "s1"}, want: dashRPCall{"GET", "/api/session/s1/org-intel", ``}},
		{args: []string{"session", "tags", "s1"}, want: dashRPCall{"GET", "/api/session/s1/tags", ``}},
		{args: []string{"session", "quality", "s1"}, want: dashRPCall{"GET", "/api/session/s1/quality", ``}},
		{args: []string{"session", "verbosity", "s1"}, want: dashRPCall{"GET", "/api/session/s1/verbosity", ``}},
		{args: []string{"session", "processes", "s1", "--limit", "10"}, want: dashRPCall{"GET", "/api/session/s1/processes?limit=10", ``}},
		{args: []string{"session", "process-summary", "s1"}, want: dashRPCall{"GET", "/api/session/s1/processes/summary", ``}},
		{args: []string{"session", "metrics", "s1", "--bucket", "10s"}, want: dashRPCall{"GET", "/api/session/s1/metrics?bucket=10s", ``}},
		{args: []string{"session", "network", "s1", "--summary", "1"}, want: dashRPCall{"GET", "/api/session/s1/network?summary=1", ``}},
		{args: []string{"session", "guard", "s1", "--include-flags", "1"}, want: dashRPCall{"GET", "/api/session/s1/guard?include_flags=1", ``}},
		{args: []string{"session", "handoff-estimate", "s1", "--to", "codex"}, want: dashRPCall{"GET", "/api/session/s1/handoff/estimate?to=codex", ``}},
		{args: []string{"session", "handoff", "s1", "--to", "codex", "--dry-run"}, want: dashRPCall{"POST", "/api/session/s1/handoff", `{"dry_run":true,"to":"codex"}`}},
		{args: []string{"session", "launch", "s1", "--to", "codex"}, want: dashRPCall{"POST", "/api/session/s1/launch", `{"to":"codex"}`}},
		{args: []string{"session", "resume", "s1"}, want: dashRPCall{"POST", "/api/session/s1/resume", `{}`}},
		{args: []string{"session", "tag", "s1", "--add", "a,b", "--favorite"}, want: dashRPCall{"POST", "/api/session/s1/tags", `{"add":["a","b"],"favorite":true}`}},
		{args: []string{"session", "score", "s1"}, want: dashRPCall{"POST", "/api/session/s1/quality", `{}`}},
	}
	for _, tc := range cases {
		got = nil
		// remote is off by default in the developer edition and compiled out
		// of the managed one (editionVerbArgs).
		args, omitted := editionVerbArgs(t, tc.args)
		err := run(args)
		if omitted {
			checkOmittedVerb(t, tc.args, verbExitCode(err), len(got))
			continue
		}
		if err != nil {
			t.Errorf("%v: %v", tc.args, err)
			continue
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("%v: sent %v, want %v", tc.args, got, tc.want)
		}
	}
	for _, line := range [][]string{
		{"remote", "standing-terminal", "revoke"},
		{"remote", "tailscale", "install"},
	} {
		got = nil
		args, omitted := editionVerbArgs(t, line)
		err := run(args)
		if omitted {
			checkOmittedVerb(t, line, verbExitCode(err), len(got))
			continue
		}
		var ec exitErr
		if !errors.As(err, &ec) || int(ec) != dashExitUsage || len(got) != 0 {
			t.Errorf("%v without --yes: err %v, sent %v; want exit 2, nothing sent", line, err, got)
		}
	}
}
