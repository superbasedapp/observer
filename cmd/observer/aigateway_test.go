package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/aigwadmin"
	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/testsupport/aigwfake"
)

// aigwFixture is a temp config whose node database is enrolled with a fake
// org server.
type aigwFixture struct {
	cfgPath string
	dir     string
	fake    *aigwfake.Server
}

func newAIGWFixture(t *testing.T, enrolled bool) aigwFixture {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "observer.db")
	cfgPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[observer]\ndb_path = \""+filepath.ToSlash(dbPath)+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake := aigwfake.New()
	t.Cleanup(fake.Close)
	_, database, cleanup, err := loadConfigAndDB(context.Background(), cfgPath)
	if err != nil {
		t.Fatalf("loadConfigAndDB: %v", err)
	}
	if enrolled {
		if err := store.New(database).WriteEnrolment(context.Background(), store.Enrolment{
			OrgID: "org-1", OrgName: "Acme", OrgServerURL: fake.URL, UserID: "scim-42", BearerKeyID: "k",
		}); err != nil {
			t.Fatalf("WriteEnrolment: %v", err)
		}
	}
	cleanup()
	return aigwFixture{cfgPath: cfgPath, dir: dir, fake: fake}
}

// run runs `observer aigateway <args> --config <cfg>` with stdin.
func (f aigwFixture) run(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := newAIGatewayCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(append(args, "--config", f.cfgPath))
	err := cmd.ExecuteContext(context.Background())
	text := out.String()
	if err != nil {
		text += "\nerror: " + err.Error()
	}
	for _, secret := range []string{aigwfake.Token, aigwfake.MintedKey, "AIzaFakeGeminiKey0123"} {
		if strings.Contains(text, secret) {
			t.Fatalf("`observer aigateway %s` printed a secret:\n%s", strings.Join(args, " "), text)
		}
	}
	return text, err
}

// TestAIGatewayCLIEndToEnd walks the how-to against a fake org server: the
// token from the environment, a provider key from stdin, the key file, env
// and the policy, with no secret in any output.
func TestAIGatewayCLIEndToEnd(t *testing.T) {
	f := newAIGWFixture(t, true)
	t.Setenv(aigwadmin.TokenEnv, aigwfake.Token)

	steps := []struct {
		name  string
		stdin string
		args  []string
		want  []string
	}{
		{"status empty", "", []string{"status"}, []string{"organization: Acme", "upstreams: 0 (0 on)", "next: no upstream yet"}},
		{"providers", "", []string{"providers"}, []string{"gemini", "Google Gemini", "kinds this gateway accepts"}},
		{"setup gemini", "AIzaFakeGeminiKey0123\n", []string{"setup", "--provider", "gemini", "--key-stdin"}, []string{"added upstream gemini", "organization key held"}},
		{"list", "", []string{"upstreams", "list"}, []string{"gemini", "on"}},
		{"status", "", []string{"status"}, []string{"upstreams: 1 (1 on)", "apps send to " + f.fake.BaseURL, "keys mint"}},
		{"policy show default", "", []string{"policy", "show"}, []string{"the built-in default"}},
		{"policy set stdin", `{"default_allow":["gemini-2.5-flash"]}`, []string{"policy", "set", "--stdin", "--yes"}, []string{"model policy stored, version 1"}},
		{"policy show stored", "", []string{"policy", "show"}, []string{"stored, version 1", "gemini-2.5-flash"}},
	}
	for _, s := range steps {
		out, err := f.run(t, s.stdin, s.args...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", s.name, err, out)
		}
		for _, w := range s.want {
			if !strings.Contains(out, w) {
				t.Fatalf("%s: output lacks %q:\n%s", s.name, w, out)
			}
		}
	}
	if u, _ := f.fake.Get("gemini"); u.Secret != "AIzaFakeGeminiKey0123" || u.Kind != "gemini" {
		t.Fatalf("the org holds %+v", u)
	}

	keyFile := filepath.Join(f.dir, "app.key")
	out, err := f.run(t, "", "keys", "mint", "--out", keyFile, "--service", "chatbot")
	if err != nil || !strings.Contains(out, "minted gateway key vk_1 for service chatbot") {
		t.Fatalf("mint: %v\n%s", err, out)
	}
	body, err := os.ReadFile(keyFile)
	if err != nil || strings.TrimSpace(string(body)) != aigwfake.MintedKey {
		t.Fatalf("key file = %q, %v", body, err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(keyFile); fi.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode = %v", fi.Mode().Perm())
		}
	}
	if out, err := f.run(t, "", "keys", "mint", "--out", keyFile); err == nil || !strings.Contains(out, "already exists") {
		t.Fatalf("mint over an existing file: %v\n%s", err, out)
	}
	var mintBody map[string]any
	for _, r := range f.fake.Seen() {
		if r.Path == aigwadmin.PathKeys {
			_ = json.Unmarshal(r.Body, &mintBody)
		}
	}
	if mintBody["user_id"] != "scim-42" {
		t.Fatalf("mint defaulted to user %v, want the signed-in member", mintBody["user_id"])
	}

	out, err = f.run(t, "", "env", "--key-file", keyFile)
	if err != nil {
		t.Fatalf("env: %v\n%s", err, out)
	}
	for _, w := range []string{
		"export SUPERBASED_AI_GATEWAY_URL='" + f.fake.BaseURL + "/gemini'",
		"export SUPERBASED_AI_GATEWAY_KEY=\"$(cat '" + keyFile + "')\"",
	} {
		if !strings.Contains(out, w) {
			t.Fatalf("env lacks %q:\n%s", w, out)
		}
	}

	if out, err := f.run(t, "", "upstreams", "disable", "gemini"); err == nil || !strings.Contains(out, "--yes") {
		t.Fatalf("disable without --yes: %v\n%s", err, out)
	}
	if out, err := f.run(t, "", "upstreams", "disable", "gemini", "--yes"); err != nil || !strings.Contains(out, "is off") {
		t.Fatalf("disable: %v\n%s", err, out)
	}
	if u, _ := f.fake.Get("gemini"); u.Enabled || u.Secret == "" {
		t.Fatalf("after disable the org holds %+v", u)
	}
	for _, r := range f.fake.Seen() {
		if r.Auth != "Bearer "+aigwfake.Token {
			t.Fatalf("%s %s sent auth %q", r.Method, r.Path, r.Auth)
		}
	}
}

// TestAIGatewayCLIRefusals: the refusals come before anything is sent.
func TestAIGatewayCLIRefusals(t *testing.T) {
	cases := []struct {
		name     string
		enrolled bool
		token    string
		stdin    string
		args     []string
		want     string
	}{
		{"not signed in", false, aigwfake.Token, "", []string{"status"}, "not signed in to an organization"},
		{"no token", true, "", "", []string{"status"}, "no organization admin API token"},
		{"wrong token shape", true, "sk-notatoken", "", []string{"status"}, "not an organization admin API token"},
		{"two stdin readers", true, "", "x\n", []string{"setup", "--provider", "openai", "--key-stdin", "--token-stdin"}, "cannot both read stdin"},
		{"unknown provider", true, aigwfake.Token, "", []string{"setup", "--provider", "nope", "--key-stdin"}, "unknown provider"},
		{"admin token as provider key", true, aigwfake.Token, aigwfake.Token + "\n", []string{"setup", "--provider", "openai", "--key-stdin"}, "not the provider's own key"},
		{"missing key env", true, aigwfake.Token, "", []string{"setup", "--provider", "openai", "--key-env", "SBO_TEST_UNSET_VAR"}, "is not set"},
		{"mint without out", true, aigwfake.Token, "", []string{"keys", "mint"}, "--out"},
		{"policy without yes", true, aigwfake.Token, "{}", []string{"policy", "set", "--stdin"}, "--yes"},
		{"policy bad field", true, aigwfake.Token, `{"allow":1}`, []string{"policy", "set", "--stdin", "--yes"}, "does not know"},
		{"env with no upstream", true, aigwfake.Token, "", []string{"env", "--format", "yaml"}, "no enabled upstream"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAIGWFixture(t, tc.enrolled)
			if tc.token != "" {
				t.Setenv(aigwadmin.TokenEnv, tc.token)
			} else {
				t.Setenv(aigwadmin.TokenEnv, "")
				_ = os.Unsetenv(aigwadmin.TokenEnv)
			}
			t.Setenv("OPENAI_API_KEY", "")
			_ = os.Unsetenv("OPENAI_API_KEY")
			out, err := f.run(t, tc.stdin, tc.args...)
			if err == nil || !strings.Contains(out, tc.want) {
				t.Fatalf("err = %v, want %q:\n%s", err, tc.want, out)
			}
			for _, r := range f.fake.Seen() {
				if r.Method != "GET" {
					t.Fatalf("a refused command changed the org: %+v", r)
				}
			}
		})
	}
}

// TestAIGatewayTokenSet: the token goes in on stdin, is kept in the
// keystore (in-memory under go test), and is what later commands use.
func TestAIGatewayTokenSet(t *testing.T) {
	f := newAIGWFixture(t, true)
	t.Setenv(aigwadmin.TokenEnv, "")
	_ = os.Unsetenv(aigwadmin.TokenEnv)
	if out, err := f.run(t, "", "token", "status"); err != nil || !strings.Contains(out, "no organization admin API token") {
		t.Fatalf("status before: %v\n%s", err, out)
	}
	if out, err := f.run(t, "not-a-token\n", "token", "set"); err == nil {
		t.Fatalf("a malformed token was kept:\n%s", out)
	}
	if out, err := f.run(t, aigwfake.Token+"\n", "token", "set"); err != nil || !strings.Contains(out, "kept in this machine's") {
		t.Fatalf("set: %v\n%s", err, out)
	}
	if out, err := f.run(t, "", "token", "status"); err != nil || !strings.Contains(out, "from keychain") {
		t.Fatalf("status after: %v\n%s", err, out)
	}
	if out, err := f.run(t, "", "status"); err != nil || !strings.Contains(out, "organization: Acme") {
		t.Fatalf("status with the kept token: %v\n%s", err, out)
	}
	if out, err := f.run(t, "", "token", "clear"); err != nil || !strings.Contains(out, "removed") {
		t.Fatalf("clear: %v\n%s", err, out)
	}
	if out, err := f.run(t, "", "status"); err == nil || !strings.Contains(out, "no organization admin API token") {
		t.Fatalf("status after clear: %v\n%s", err, out)
	}
}

// TestAIGatewayTokenFileMustBeOwnerOnly: a token file other users can read
// is refused.
func TestAIGatewayTokenFileMustBeOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits")
	}
	f := newAIGWFixture(t, true)
	t.Setenv(aigwadmin.TokenEnv, "")
	_ = os.Unsetenv(aigwadmin.TokenEnv)
	p := filepath.Join(f.dir, "tok")
	if err := os.WriteFile(p, []byte(aigwfake.Token+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := f.run(t, "", "status", "--token-file", p); err == nil || !strings.Contains(out, "can be read by other users") {
		t.Fatalf("world-readable token file: %v\n%s", err, out)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := f.run(t, "", "status", "--token-file", p); err != nil {
		t.Fatalf("owner-only token file: %v\n%s", err, out)
	}
}
