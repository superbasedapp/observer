package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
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
		for _, major := range []int{0, 1, 2} {
			t.Run(fmt.Sprintf("%s/v%d", tc.name, major), func(t *testing.T) {
				home, proj := t.TempDir(), t.TempDir()
				env := append([]string{"HOME=" + home}, tc.setup(t, home, proj)...)
				if got, _ := zenpass.Keyed(opencodeZenKeyFacts(env, proj, major)); got != tc.want {
					t.Fatalf("keyed = %v, want %v", got, tc.want)
				}
			})
		}
	}
}

// writeZenFile writes body at p, making its directories.
func writeZenFile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// zenKeyConfig is a config document holding a Zen key.
const zenKeyConfig = `{"provider":{"opencode":{"options":{"apiKey":"sk-zen"}}}}`

// TestOpencodeZenKeyFactsWalk (fork review OC-1): a key in a config file
// OpenCode reads above the launch directory, in OPENCODE_CONFIG_DIR, in
// ~/.opencode or in OpenCode 2's system directory makes the launch keyed;
// OpenCode 1 stops at the worktree; turning project config off skips the walk.
func TestOpencodeZenKeyFactsWalk(t *testing.T) {
	old := opencodeSystemConfigDir
	t.Cleanup(func() { opencodeSystemConfigDir = old })
	sysDir := t.TempDir()
	opencodeSystemConfigDir = func([]string) string { return sysDir }

	for _, tc := range []struct {
		name string
		// setup lays files out under base and returns the launch directory
		// (relative to base) and extra environment.
		setup func(t *testing.T, base, home string) (string, []string)
		want  map[int]bool // by major version: 0 unknown, 1, 2
	}{
		{"key in the git root, launch from a subdirectory", func(t *testing.T, base, _ string) (string, []string) {
			writeZenFile(t, filepath.Join(base, "repo", ".git", "HEAD"), "ref: refs/heads/main\n")
			writeZenFile(t, filepath.Join(base, "repo", "opencode.jsonc"), "// root\n"+zenKeyConfig)
			return filepath.Join("repo", "a", "b"), nil
		}, map[int]bool{0: true, 1: true, 2: true}},
		{"key in an ancestor .opencode dir", func(t *testing.T, base, _ string) (string, []string) {
			writeZenFile(t, filepath.Join(base, "repo", ".git"), "gitdir: elsewhere\n")
			writeZenFile(t, filepath.Join(base, "repo", ".opencode", "opencode.json"), zenKeyConfig)
			return filepath.Join("repo", "a"), nil
		}, map[int]bool{0: true, 1: true, 2: true}},
		{"key above the worktree: OpenCode 1 stops at .git, OpenCode 2 does not", func(t *testing.T, base, _ string) (string, []string) {
			writeZenFile(t, filepath.Join(base, "opencode.json"), zenKeyConfig)
			writeZenFile(t, filepath.Join(base, "repo", ".git", "HEAD"), "x")
			return filepath.Join("repo", "a"), nil
		}, map[int]bool{0: true, 1: false, 2: true}},
		{"OPENCODE_CONFIG_DIR", func(t *testing.T, base, _ string) (string, []string) {
			writeZenFile(t, filepath.Join(base, "cfgdir", "opencode.jsonc"), zenKeyConfig)
			return "proj", []string{"OPENCODE_CONFIG_DIR=" + filepath.Join(base, "cfgdir")}
		}, map[int]bool{0: true, 1: true, 2: true}},
		{"~/.opencode", func(t *testing.T, _, home string) (string, []string) {
			writeZenFile(t, filepath.Join(home, ".opencode", "opencode.json"), zenKeyConfig)
			return "proj", nil
		}, map[int]bool{0: true, 1: true, 2: true}},
		{"system directory: OpenCode 2 only", func(t *testing.T, _, _ string) (string, []string) {
			writeZenFile(t, filepath.Join(sysDir, "opencode.json"), zenKeyConfig)
			t.Cleanup(func() { _ = os.Remove(filepath.Join(sysDir, "opencode.json")) })
			return "proj", nil
		}, map[int]bool{0: true, 1: false, 2: true}},
		{"project config off", func(t *testing.T, base, _ string) (string, []string) {
			writeZenFile(t, filepath.Join(base, "repo", "opencode.json"), zenKeyConfig)
			return "repo", []string{"OPENCODE_DISABLE_PROJECT_CONFIG=TRUE"}
		}, map[int]bool{0: false, 1: false, 2: false}},
		{"OpenCode 2 reads CONFIG_PROJECT_DISABLE first", func(t *testing.T, base, _ string) (string, []string) {
			writeZenFile(t, filepath.Join(base, "repo", "opencode.json"), zenKeyConfig)
			return "repo", []string{"OPENCODE_DISABLE_PROJECT_CONFIG=1", "OPENCODE_CONFIG_PROJECT_DISABLE=false"}
		}, map[int]bool{0: true, 1: false, 2: true}},
	} {
		for _, major := range []int{0, 1, 2} {
			t.Run(fmt.Sprintf("%s/v%d", tc.name, major), func(t *testing.T) {
				base, home := t.TempDir(), t.TempDir()
				rel, extra := tc.setup(t, base, home)
				dir := filepath.Join(base, rel)
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				env := append([]string{"HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, "xdg")}, extra...)
				if got, why := zenpass.Keyed(opencodeZenKeyFacts(env, dir, major)); got != tc.want[major] {
					t.Fatalf("keyed = %v (%s), want %v", got, why, tc.want[major])
				}
			})
		}
	}
}

// TestOpencodeProjectDirs: the walk lists the launch directory first, stops at
// the worktree for OpenCode 1, reaches the root otherwise, and is capped.
func TestOpencodeProjectDirs(t *testing.T) {
	base := t.TempDir()
	deep := filepath.Join(base, "repo", "a", "b")
	if err := os.MkdirAll(filepath.Join(base, "repo", ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	v1 := opencodeProjectDirs(deep, 1)
	if len(v1) != 3 || v1[0] != deep || v1[2] != filepath.Join(base, "repo") {
		t.Fatalf("v1 walk = %q", v1)
	}
	v2 := opencodeProjectDirs(deep, 2)
	if last := v2[len(v2)-1]; filepath.Dir(last) != last {
		t.Fatalf("v2 walk ends at %q, not the root", last)
	}
	// A launch directory 100 levels deep (past the old cap of 64) still
	// walks to the root, so a key in an upper directory is read.
	hundred := base
	for i := 0; i < 100; i++ {
		hundred = filepath.Join(hundred, "h")
	}
	if dirs := opencodeProjectDirs(hundred, 2); filepath.Dir(dirs[len(dirs)-1]) != dirs[len(dirs)-1] {
		t.Fatalf("a 100-level walk stopped at %q (%d directories), not the root", dirs[len(dirs)-1], len(dirs))
	}
	long := base
	for i := 0; i < opencodeMaxWalk+5; i++ {
		long = filepath.Join(long, "d")
	}
	if n := len(opencodeProjectDirs(long, 2)); n != opencodeMaxWalk {
		t.Fatalf("walk of a deep path visited %d directories, want the cap %d", n, opencodeMaxWalk)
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

// TestZenPassThroughOn: the daemon and the launcher serve the keyless
// pass-through only while [proxy] zen_pass_through is on and the Zen lane is
// configured (fork review ZEN-3).
func TestZenPassThroughOn(t *testing.T) {
	cfg := config.Default()
	if !zenPassThroughOn(cfg) {
		t.Fatal("default config: pass-through off, want on (the shipped default)")
	}
	off := config.Default()
	off.Proxy.ZenPassThrough = false
	if zenPassThroughOn(off) {
		t.Fatal("zen_pass_through = false: pass-through on")
	}
	noLane := config.Default()
	noLane.Proxy.AgentUpstreams = map[string]string{config.OpenCodeZenLane: ""}
	if zenPassThroughOn(noLane) {
		t.Fatal("no Zen lane: pass-through on")
	}
}

// TestOpencodeOpenAIContent: with the pass-through off, a keyless launch
// keeps only the openai route (no HTTPS_PROXY), and says so.
func TestOpencodeOpenAIContent(t *testing.T) {
	env := opencodeOpenAIContent([]string{"PATH=/bin"}, "http://127.0.0.1:8820/v1")
	if v, _ := lookupEnvValue(env, "HTTPS_PROXY"); v != "" {
		t.Fatalf("HTTPS_PROXY = %q", v)
	}
	cc, _ := lookupEnvValue(env, "OPENCODE_CONFIG_CONTENT")
	if !strings.Contains(cc, `"openai"`) || strings.Contains(cc, zenpass.Lane) {
		t.Fatalf("OPENCODE_CONFIG_CONTENT = %q", cc)
	}
	if env := opencodeOpenAIContent([]string{"PATH=/bin"}, ""); len(env) != 1 {
		t.Fatalf("env changed with no openai route: %q", env)
	}
	if n := opencodeZenPassOffNotice(zenpass.Pass(zenpass.PassFacts{Lane: true}).Reason); !strings.Contains(n, "zen_pass_through = false") || !strings.Contains(n, "does not see them") {
		t.Fatal(n)
	}
}
