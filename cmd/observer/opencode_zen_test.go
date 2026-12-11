package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/zenpass"
)

// TestOpencodeZenKeyFacts: each place OpenCode reads a Zen key makes the
// launch keyed, and a fresh home is keyless.
func TestOpencodeZenKeyFacts(t *testing.T) {
	write := func(t *testing.T, p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, home, proj string) []string
		want  bool
	}{
		{"fresh home", func(*testing.T, string, string) []string { return nil }, false},
		{"env key", func(*testing.T, string, string) []string { return []string{"OPENCODE_API_KEY=sk-zen"} }, true},
		{"auth.json entry", func(t *testing.T, home, _ string) []string {
			write(t, filepath.Join(home, ".local/share/opencode/auth.json"), `{"opencode":{"type":"api","key":"k"}}`)
			return nil
		}, true},
		{"auth.json other provider only", func(t *testing.T, home, _ string) []string {
			write(t, filepath.Join(home, ".local/share/opencode/auth.json"), `{"anthropic":{"type":"api","key":"k"}}`)
			return nil
		}, false},
		{"global jsonc apiKey", func(t *testing.T, home, _ string) []string {
			write(t, filepath.Join(home, ".config/opencode/opencode.jsonc"), "{\n // mine\n \"provider\":{\"opencode\":{\"options\":{\"apiKey\":\"{env:ZEN}\"}}}}")
			return nil
		}, true},
		{"project public placeholder", func(t *testing.T, _, proj string) []string {
			write(t, filepath.Join(proj, "opencode.json"), `{"provider":{"opencode":{"options":{"apiKey":"public"}}}}`)
			return nil
		}, false},
		{"caller config content", func(*testing.T, string, string) []string {
			return []string{`OPENCODE_CONFIG_CONTENT={"provider":{"opencode":{"options":{"apiKey":"sk"}}}}`}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, proj := t.TempDir(), t.TempDir()
			env := append([]string{"HOME=" + home}, tc.setup(t, home, proj)...)
			if got, _ := zenpass.Keyed(opencodeZenKeyFacts(env, proj)); got != tc.want {
				t.Fatalf("keyed = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestPrepareOpencodeZenPass: the keyless route sets HTTPS_PROXY to the
// proxy with the model label, keeps loopback and the providers direct,
// never names the Zen lane, and leaves a caller's HTTPS_PROXY alone.
func TestPrepareOpencodeZenPass(t *testing.T) {
	env, passed := prepareOpencodeZenPass([]string{"PATH=/bin", "NO_PROXY=corp.example"}, "http://127.0.0.1:8820/", "http://127.0.0.1:8820/v1", "opencode/big-pickle")
	if !passed {
		t.Fatal("not passed")
	}
	if v, _ := lookupEnvValue(env, "HTTPS_PROXY"); v != "http://big-pickle@127.0.0.1:8820" {
		t.Fatalf("HTTPS_PROXY = %q", v)
	}
	np, _ := lookupEnvValue(env, "NO_PROXY")
	if !strings.HasPrefix(np, "corp.example,127.0.0.1,localhost") || !strings.Contains(np, "api.anthropic.com") || strings.Contains(np, "opencode.ai") {
		t.Fatalf("NO_PROXY = %q", np)
	}
	if v, _ := lookupEnvValue(env, "no_proxy"); v != np {
		t.Fatalf("no_proxy = %q", v)
	}
	if v, _ := lookupEnvValue(env, "HTTP_PROXY"); v != "" {
		t.Fatalf("HTTP_PROXY set: %q", v)
	}
	cc, _ := lookupEnvValue(env, "OPENCODE_CONFIG_CONTENT")
	if strings.Contains(cc, zenpass.Lane) || !strings.Contains(cc, `"openai"`) {
		t.Fatalf("OPENCODE_CONFIG_CONTENT = %q", cc)
	}
	// Another provider's model or none: the label says the model is unknown.
	env, _ = prepareOpencodeZenPass([]string{"PATH=/bin"}, "http://127.0.0.1:8820", "", "anthropic/claude")
	if v, _ := lookupEnvValue(env, "HTTPS_PROXY"); v != "http://unknown@127.0.0.1:8820" {
		t.Fatalf("HTTPS_PROXY = %q", v)
	}
	if _, ok := lookupEnvValue(env, "OPENCODE_CONFIG_CONTENT"); ok {
		t.Fatal("config content written with no openai route")
	}
	// A caller's HTTPS_PROXY wins.
	env, passed = prepareOpencodeZenPass([]string{"https_proxy=http://corp:3128"}, "http://127.0.0.1:8820", "", "")
	if passed {
		t.Fatal("passed over a caller's https_proxy")
	}
	if v, _ := lookupEnvValue(env, "HTTPS_PROXY"); v != "" {
		t.Fatalf("HTTPS_PROXY = %q", v)
	}
}

func TestOpencodeLaunchModel(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, ""},
		{[]string{"--model", "opencode/big-pickle"}, "opencode/big-pickle"},
		{[]string{"run", "-m", "opencode/x", "hi"}, "opencode/x"},
		{[]string{"--model=opencode/y"}, "opencode/y"},
		{[]string{"-m"}, ""},
	} {
		if got := opencodeLaunchModel(tc.args); got != tc.want {
			t.Errorf("%v = %q, want %q", tc.args, got, tc.want)
		}
	}
}

func TestOpencodeZenNotice(t *testing.T) {
	if s := opencodeZenNotice(true, true, "OPENCODE_API_KEY is set"); !strings.Contains(s, "paid") {
		t.Fatal(s)
	}
	if s := opencodeZenNotice(false, true, ""); !strings.Contains(s, "cannot check prompts") || !strings.Contains(s, "zero cost") {
		t.Fatal(s)
	}
	if s := opencodeZenNotice(false, false, ""); !strings.Contains(s, "does not see them") {
		t.Fatal(s)
	}
}
