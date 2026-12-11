package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestDashVerbs_misc runs every T10b misc verb once against a stubbed daemon
// and pins the method, path (with query) and body it sends, plus the exit
// code of a destructive verb run without --yes.
func TestDashVerbs_misc(t *testing.T) {
	type call struct{ method, path, body string }
	var got []call
	orig := dashCall
	t.Cleanup(func() { dashCall = orig })
	dashCall = func(_ context.Context, _ string, method, path string, body []byte) (dashResponse, error) {
		got = append(got, call{method, path, string(body)})
		return dashResponse{Status: 200, Body: []byte(`{"ok":true}`)}, nil
	}
	exitOf := func(args ...string) int {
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
		{[]string{"agent-config", "preview", "--tool", "claude-code", "--file-id", "user"}, call{"POST", "/api/agent-config/preview", `{"file_id":"user","tool":"claude-code"}`}},
		{[]string{"agent-config", "common", "preview", "model", "--value", "x"}, call{"POST", "/api/agent-config/common/preview", `{"key":"model","value":"x"}`}},
		{[]string{"agent-config", "instructions", "new-path", "--tool", "codex", "--name", "a"}, call{"GET", "/api/agent-config/instructions/new-path?name=a&tool=codex", ""}},
		{[]string{"arena", "diff", "r1", "c1"}, call{"GET", "/api/arena/runs/r1/diff/c1", ""}},
		{[]string{"arena", "candidate", "r1", "c1", "keep", "--yes"}, call{"POST", "/api/arena/runs/r1/action/c1", `{"action":"keep"}`}},
		{[]string{"backfill", "status"}, call{"GET", "/api/backfill/status", ""}},
		{[]string{"backfill", "jobs"}, call{"GET", "/api/backfill/jobs", ""}},
		{[]string{"backfill", "job", "j1"}, call{"GET", "/api/backfill/jobs/j1", ""}},
		{[]string{"cloud", "digests", "--limit", "5"}, call{"GET", "/api/cloud/digests?limit=5", ""}},
		{[]string{"cloud", "events", "--since", "2026-12-01T00:00:00Z"}, call{"GET", "/api/cloud/events?since=2026-12-01T00%3A00%3A00Z", ""}},
		{[]string{"cloud", "ledger"}, call{"GET", "/api/cloud/ledger", ""}},
		{[]string{"cloud", "session", "s1"}, call{"GET", "/api/cloud/session/s1", ""}},
		{[]string{"codex-support", "--days", "7"}, call{"GET", "/api/codex/support?days=7", ""}},
		{[]string{"compaction", "events", "--tool", "claude-code"}, call{"GET", "/api/compaction/events?tool=claude-code", ""}},
		{[]string{"components", "preview", "--data", `{"change":{}}`}, call{"POST", "/api/components/preview", `{"change":{}}`}},
		{[]string{"components", "purge-preview", "security.deps"}, call{"POST", "/api/components/purge/preview", `{"component":"security.deps"}`}},
		{[]string{"config", "backup", "show"}, call{"GET", "/api/config/backup", ""}},
		{[]string{"config", "backup", "restore", "--yes"}, call{"POST", "/api/config/backup", `{}`}},
		{[]string{"config", "pricing-defaults"}, call{"GET", "/api/config/pricing/defaults", ""}},
		{[]string{"cost", "display"}, call{"GET", "/api/cost-display", ""}},
		{[]string{"cowork", "reconcile"}, call{"GET", "/api/cowork/reconcile", ""}},
		{[]string{"org", "probe", "https://org.example"}, call{"POST", "/api/enrolment/probe", `{"org_url":"https://org.example"}`}},
		{[]string{"org", "grant", "decide", "o1", "--accept", "--yes"}, call{"POST", "/api/enrolment/grant-decision", `{"accept":true,"offer_id":"o1"}`}},
		{[]string{"file", "state", "/tmp/a.go"}, call{"GET", "/api/file/state?path=%2Ftmp%2Fa.go", ""}},
		{[]string{"governance", "show"}, call{"GET", "/api/governance", ""}},
		{[]string{"instances", "list"}, call{"GET", "/api/instances", ""}},
		{[]string{"instances", "connect", "box", "--yes"}, call{"POST", "/api/instances/box/connect", `{}`}},
		{[]string{"instances", "disconnect", "box"}, call{"POST", "/api/instances/box/disconnect", `{}`}},
		{[]string{"instances", "test", "box"}, call{"POST", "/api/instances/box/test", `{}`}},
		{[]string{"intel", "digests"}, call{"GET", "/api/intel/digests", ""}},
		{[]string{"jobs", "list", "--mode", "doctor-integrity"}, call{"GET", "/api/jobs?mode=doctor-integrity", ""}},
		{[]string{"jobs", "show", "j9"}, call{"GET", "/api/jobs/j9", ""}},
		{[]string{"jobs", "cancel", "doctor-integrity", "j9", "--yes"}, call{"POST", "/api/jobs/doctor-integrity/cancel", `{"job_id":"j9"}`}},
		{[]string{"jobs", "cancel", "reclaim-cleanup", "j8", "--yes"}, call{"POST", "/api/jobs/reclaim-cleanup/cancel", `{"job_id":"j8"}`}},
		{[]string{"mcp", "value", "--days", "14"}, call{"GET", "/api/mcp/value?days=14", ""}},
		{[]string{"me", "credentials", "--check", "1"}, call{"GET", "/api/me/credentials?check=1", ""}},
		{[]string{"me", "machine"}, call{"GET", "/api/me/machine", ""}},
		{[]string{"me", "tool-accounts"}, call{"GET", "/api/me/tool-accounts", ""}},
		{[]string{"own-agents", "list"}, call{"GET", "/api/own-agents", ""}},
		{[]string{"patterns", "timeseries", "--days", "3"}, call{"GET", "/api/patterns/timeseries?days=3", ""}},
		{[]string{"sdk", "receiver"}, call{"GET", "/api/sdk/receiver", ""}},
		{[]string{"search", "foo bar", "--limit", "5"}, call{"GET", "/api/search?limit=5&q=foo+bar", ""}},
		{[]string{"status", "scoped", "--tool", "codex"}, call{"GET", "/api/status/scoped?tool=codex", ""}},
		{[]string{"suggest", "write", "--project-root", "/p", "--target", "claude", "--yes"}, call{"POST", "/api/suggest/write", `{"project_root":"/p","target":"claude"}`}},
		{[]string{"timeseries", "actions", "--gran", "day"}, call{"GET", "/api/timeseries/actions?gran=day", ""}},
		{[]string{"tools", "breakdown", "--project", "/p"}, call{"GET", "/api/tools/breakdown?project=%2Fp", ""}},
	}
	for _, tc := range cases {
		got = nil
		// The verb's component may be inactive or absent in this edition
		// (editionVerbArgs).
		args, omitted := editionVerbArgs(t, tc.args)
		e := exitOf(args...)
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
	// A destructive verb without --yes is a usage error and sends nothing.
	for _, line := range [][]string{
		{"config", "backup", "restore"},
		{"jobs", "cancel", "doctor-integrity", "j1"},
		{"arena", "candidate", "r", "c", "discard"},
	} {
		got = nil
		args, omitted := editionVerbArgs(t, line)
		e := exitOf(args...)
		if omitted {
			checkOmittedVerb(t, line, e, len(got))
			continue
		}
		if e != 2 {
			t.Errorf("%v: exit %d, want 2", line, e)
		}
		if len(got) != 0 {
			t.Errorf("%v: sent %v, want nothing", line, got)
		}
	}
}
