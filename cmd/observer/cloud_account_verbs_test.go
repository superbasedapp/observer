//go:build !sbo_omit_cloud_intelligence

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
)

// TestCloudAccountVerbs runs every `observer cloud` account verb once against
// a stubbed device call and pins the request it sends (op, id, query, body)
// and the exit codes: 0 ok, 1 refused or failed, 2 usage.
func TestCloudAccountVerbs(t *testing.T) {
	var got []cloudgateway.AccountRequest
	var answer []byte
	var fail error
	orig := cloudAccountCall
	t.Cleanup(func() { cloudAccountCall = orig })
	cloudAccountCall = func(_ context.Context, _, _, _ string, req cloudgateway.AccountRequest) ([]byte, error) {
		got = append(got, req)
		return answer, fail
	}
	tokenFile := filepath.Join(t.TempDir(), "broker")
	if err := os.WriteFile(tokenFile, []byte("dev:alice\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(t.TempDir(), "export.json")
	// Cloud intelligence is off by default in the developer edition: each
	// line runs with it selected, as on a node that turned it on.
	sel := selectConfigArgs(t, "cloud.intelligence")
	run := func(args ...string) (int, string) {
		root := newRootCmd()
		root.SetArgs(append(append([]string{"cloud"}, args...), sel...))
		var out strings.Builder
		root.SetOut(&out)
		root.SetErr(&strings.Builder{})
		err := root.Execute()
		if err == nil {
			return 0, out.String()
		}
		var ec exitErr
		if errors.As(err, &ec) {
			return int(ec), out.String()
		}
		return -1, out.String()
	}
	type want struct {
		op    cloudgateway.AccountOp
		id    string
		query map[string]string
		body  string
	}
	cases := []struct {
		args []string
		exit int
		want *want
	}{
		{args: []string{"devices", "list"}, want: &want{op: cloudgateway.AccountDevices}},
		{args: []string{"devices", "sign-out", "dev-1"}, exit: 2},
		{args: []string{"devices", "sign-out", "dev-1", "--yes"}, want: &want{op: cloudgateway.AccountDeviceSignOut, id: "dev-1"}},
		{args: []string{"org", "create", "--name", "Team"}, exit: 2},
		{args: []string{"org", "create", "--name", "Team", "--slug", "team"}, want: &want{op: cloudgateway.AccountOrgCreate, body: `{"display_name":"Team","slug":"team"}`}},
		{args: []string{"org", "slug-check", "team"}, want: &want{op: cloudgateway.AccountOrgSlugCheck, query: map[string]string{"slug": "team"}}},
		{args: []string{"org", "show", "o1"}, want: &want{op: cloudgateway.AccountOrgShow, id: "o1"}},
		{args: []string{"org", "show"}, exit: 2},
		{args: []string{"org", "rename", "o1", "--name", "New"}, want: &want{op: cloudgateway.AccountOrgRename, id: "o1", body: `{"display_name":"New"}`}},
		{args: []string{"org", "billing", "o1"}, want: &want{op: cloudgateway.AccountOrgBilling, id: "o1"}},
		{args: []string{"org", "deletion", "show", "o1"}, want: &want{op: cloudgateway.AccountOrgDeletion, id: "o1"}},
		{args: []string{"org", "deletion", "request", "o1", "--confirm-slug", "team"}, exit: 2},
		{args: []string{"org", "deletion", "request", "o1", "--confirm-slug", "team", "--broker-token-file", tokenFile, "--yes"}, want: &want{op: cloudgateway.AccountOrgDeletionOpen, id: "o1", body: `{"broker_token":"dev:alice","confirm_slug":"team"}`}},
		{args: []string{"org", "deletion", "cancel", "o1", "--yes"}, want: &want{op: cloudgateway.AccountOrgDeletionStop, id: "o1"}},
		{args: []string{"org", "signin-policy", "show", "o1"}, want: &want{op: cloudgateway.AccountOrgSigninPolicy, id: "o1"}},
		{args: []string{"org", "signin-policy", "set", "o1", "--yes"}, exit: 2},
		{args: []string{"org", "signin-policy", "set", "o1", "--require-second-factor=false", "--yes"}, want: &want{op: cloudgateway.AccountOrgSetSignin, id: "o1", body: `{"require_second_factor":false}`}},
		{args: []string{"billing"}, want: &want{op: cloudgateway.AccountBilling}},
		{args: []string{"account", "deletion-precheck"}, want: &want{op: cloudgateway.AccountDeletionPrecheck}},
		{args: []string{"exports", "create"}, want: &want{op: cloudgateway.AccountExportCreate, body: `{}`}},
		{args: []string{"exports", "list"}, want: &want{op: cloudgateway.AccountExports}},
		{args: []string{"exports", "download", "e1", "-o", outFile}, want: &want{op: cloudgateway.AccountExportDownload, id: "e1"}},
		{args: []string{"machines"}, want: &want{op: cloudgateway.AccountMachines}},
	}
	answer = []byte(`{"ok":true}`)
	ops := map[cloudgateway.AccountOp]bool{}
	for _, tc := range cases {
		got = nil
		if e, _ := run(tc.args...); e != tc.exit {
			t.Errorf("%v: exit %d, want %d", tc.args, e, tc.exit)
		}
		if tc.want == nil {
			if len(got) != 0 {
				t.Errorf("%v: sent %+v, want nothing sent", tc.args, got)
			}
			continue
		}
		if len(got) != 1 {
			t.Errorf("%v: sent %d requests, want 1", tc.args, len(got))
			continue
		}
		r := got[0]
		ops[r.Op] = true
		if r.Op != tc.want.op || r.ID != tc.want.id || string(r.Body) != tc.want.body || len(r.Query) != len(tc.want.query) {
			t.Errorf("%v: sent %+v (body %s), want %+v", tc.args, r, r.Body, *tc.want)
		}
		for k, v := range tc.want.query {
			if r.Query[k] != v {
				t.Errorf("%v: query %s=%q, want %q", tc.args, k, r.Query[k], v)
			}
		}
	}
	if len(ops) != len(cloudAccountVerbs) {
		t.Errorf("the cases cover %d ops, the table has %d verbs", len(ops), len(cloudAccountVerbs))
	}
	if b, err := os.ReadFile(outFile); err != nil || string(b) != `{"ok":true}` {
		t.Errorf("download wrote %q, %v", b, err)
	}

	// A transport failure is exit 1 with nothing on stdout.
	fail = errors.New("boom")
	if e, out := run("billing"); e != 1 || out != "" {
		t.Errorf("failed call: exit %d out %q, want 1 and nothing", e, out)
	}
}

// cloudAccountGuardLines is one command line per account verb (placeholder
// arguments filled in), mapped to whether the verb writes: the guard test
// checks each is as guarded as its console route.
func cloudAccountGuardLines() map[string]bool {
	out := make(map[string]bool, len(cloudAccountVerbs))
	for _, v := range cloudAccountVerbs {
		line := "cloud " + v.Path
		for _, a := range []string{v.IDArg, v.QueryArg} {
			if a != "" {
				line += " x"
			}
		}
		out[line] = v.Write || v.Destructive
	}
	return out
}
