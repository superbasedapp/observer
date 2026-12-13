package main

import (
	"context"
	"strings"
	"testing"
)

// TestStaffReadVerbs runs every staff read verb once against a stubbed
// screen and pins the path it reads and the exit (an error on non-2xx).
func TestStaffReadVerbs(t *testing.T) {
	var got []string
	status := 200
	orig := staffReadCall
	t.Cleanup(func() { staffReadCall = orig })
	staffReadCall = func(_ context.Context, path string) (int, []byte, error) {
		got = append(got, path)
		return status, []byte(`{"ok":true}`), nil
	}
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"log", "--limit", "5", "--verb", "support.signin"}, "/staff/api/log?limit=5&verb=support.signin"},
		{[]string{"availability", "list"}, "/staff/api/availability"},
		{[]string{"availability", "preview"}, "/staff/api/availability/preview"},
		{[]string{"features"}, "/staff/api/features"},
		{[]string{"orgs", "list"}, "/staff/api/orgs"},
		{[]string{"orgs", "show", "o-1"}, "/staff/api/orgs/o-1"},
		{[]string{"orgs", "components", "o-1"}, "/staff/api/orgs/o-1/components"},
		{[]string{"assistant"}, "/staff/api/assistant"},
		{[]string{"telemetry", "overview", "--from", "2026-09-01", "--to", "2026-09-30"}, "/staff/api/telemetry/overview?from=2026-09-01&to=2026-09-30"},
		{[]string{"telemetry", "models"}, "/staff/api/telemetry/models"},
		{[]string{"telemetry", "errors", "--install", "inst-0123456789ab"}, "/staff/api/telemetry/errors?install=inst-0123456789ab"},
		{[]string{"telemetry", "install", "--install", "inst-0123456789ab", "--event", "error"}, "/staff/api/telemetry/install?event=error&install=inst-0123456789ab"},
	}
	if len(cases) != len(staffReadVerbs) {
		t.Fatalf("%d cases for %d verbs", len(cases), len(staffReadVerbs))
	}
	run := func(args ...string) (string, error) {
		root := newRootCmd()
		root.SetArgs(append([]string{"staff"}, args...))
		var out strings.Builder
		root.SetOut(&out)
		root.SetErr(&strings.Builder{})
		err := root.Execute()
		return out.String(), err
	}
	for _, tc := range cases {
		got = nil
		out, err := run(tc.args...)
		if err != nil || len(got) != 1 || got[0] != tc.want || !strings.Contains(out, `"ok": true`) {
			t.Errorf("%v: err %v, read %v, out %q; want %s", tc.args, err, got, out, tc.want)
		}
	}
	got = nil
	if _, err := run("orgs", "show", "a/b"); err == nil || len(got) != 0 {
		t.Errorf("an id with a slash: err %v, read %v", err, got)
	}
	if _, err := run("orgs", "show"); err == nil {
		t.Error("orgs show without an id succeeded")
	}
	status = 404
	if _, err := run("orgs", "show", "nope"); err == nil {
		t.Error("a 404 exited 0")
	}
}
