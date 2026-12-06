package main

import (
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/publictree"
)

// TestExecBuildTargets: the call shapes the repo's binary-building tests
// use, and the shapes that build nothing.
func TestExecBuildTargets(t *testing.T) {
	pkgDirs := map[string]bool{"cmd/observer": true, "cmd/observer-cloud": true, "cmd/x/sub": true, "tests/e2e": true, "tests/e2e/helper": true}
	rows := []struct {
		name, body string
		want       []string
	}{
		{"go literal", `exec.Command("go", "build", "-o", out, "./cmd/observer")`, []string{"cmd/observer"}},
		{"go binary in a variable (tests/hookbudget)", `exec.Command(gobin, "build", "-o", out, "./cmd/observer")`, []string{"cmd/observer"}},
		{"CommandContext", `exec.CommandContext(ctx, "go", "run", "./cmd/observer-cloud")`, []string{"cmd/observer-cloud"}},
		{"args in a slice", `args := []string{"build", "./cmd/observer"}; exec.Command("go", args...)`, []string{"cmd/observer"}},
		{"go test of a pattern", `exec.Command("go", "test", "./cmd/x/...")`, []string{"cmd/x/sub"}},
		{"relative to the package", `exec.Command("go", "build", "./helper")`, []string{"tests/e2e/helper"}},
		{"go list with its arguments in a slice", `exec.Command("go", append([]string{"list", "-json"}, args...)...); _ = "./..."`, nil},
		{"a wrapper's call site", `command(ctx, root, env, "go", "build", "-o", out, "./cmd/observer")`, []string{"cmd/observer"}},
		{"the wrapper itself", `exec.CommandContext(ctx, name, args...)`, nil},
		{"only what follows the verb", `exec.Command("go", "list", "./..."); command(ctx, "go", "build", "./cmd/observer")`, []string{"cmd/observer"}},
		{"targets in a table (tests/sdke2e)", `for _, t := range []struct{ out, pkg string }{{"a", "./cmd/observer"}} { exec.Command("go", "build", "-o", t.out, t.pkg) }`, []string{"cmd/observer"}},
		{"go binary from a call", `exec.Command(filepath.Join(goroot, "bin", "go"), "build", "./cmd/observer-cloud")`, []string{"cmd/observer-cloud"}},
		{"a bare ./... is the package's own tree", `exec.Command("go", "build", "./...")`, []string{"tests/e2e", "tests/e2e/helper"}},
		{"another tool", `exec.Command("git", "build", "./cmd/observer")`, nil},
		{"no compiling verb", `exec.Command("go", "env", "GOPATH"); _ = "./cmd/observer"`, nil},
		{"not a package", `exec.Command("go", "build", "./testdata/x")`, nil},
		{"any call naming go and a verb (a wrapper's call site cannot be told from a print)", `fmt.Println("go", "build", "./cmd/observer")`, []string{"cmd/observer"}},
		{"no go literal and not an exec call", `fmt.Println("build", "./cmd/observer")`, nil},
	}
	for _, r := range rows {
		src := "package e2e\n\nfunc f() {\n\t" + r.body + "\n}\n"
		f, err := parser.ParseFile(token.NewFileSet(), "x_test.go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		got := execBuildTargets(f, []byte(src), "tests/e2e", pkgDirs)
		if len(got) == 0 {
			got = nil
		}
		if !reflect.DeepEqual(got, r.want) {
			t.Errorf("%s: got %v, want %v", r.name, got, r.want)
		}
	}
}

// TestExecBuildReadersFindTheKnownReaders: with internal/statusline (a
// package cmd/observer imports, not one any of these tests imports)
// changed, the tests that build cmd/observer by exec are selected, and a
// change below cmd/observer-cloud selects the platform CA ceremony test
// (S2 of the v1.49.0 round-3 review: internal/statusline/segments.go
// selected none of them).
func TestExecBuildReadersFindTheKnownReaders(t *testing.T) {
	if testing.Short() {
		t.Skip("lists the whole module")
	}
	root, module, err := moduleRoot()
	if err != nil {
		t.Skip(err)
	}
	pkgs, err := listPackages(root)
	if err != nil {
		t.Fatal(err)
	}
	pkgDirs := map[string]bool{}
	for _, p := range pkgs {
		pkgDirs[p.rel] = true
	}
	ls, err := goListJSON(root, "-test", "-deps=false", "./...")
	if err != nil {
		t.Fatal(err)
	}
	closure := buildClosure(ls)
	public := publictree.In(root)
	for _, r := range []struct {
		changed string
		want    []string
		private bool
	}{
		{"internal/statusline", []string{"tests/e2e/oneshot", "tests/e2e/statusline", "tests/hookbudget"}, false},
		{"internal/cloudserver/api", []string{"deploy/saas-ovh/platform-ca"}, true},
	} {
		if r.private && public {
			continue
		}
		got, err := execBuildReaders(root, module, pkgs, pkgDirs, closure, map[string]bool{importPath(module, r.changed): true})
		if err != nil {
			t.Fatal(err)
		}
		have := map[string]bool{}
		for _, g := range got {
			have[g] = true
		}
		for _, w := range r.want {
			if !have[w] {
				t.Errorf("a change in %s: %s builds a binary over it by exec and is not selected (got %v)", r.changed, w, got)
			}
		}
	}
}

// TestAffectedSelectsExecBuilders: through affected, in every mode, a
// change to a package a built binary imports selects the test that builds
// it, and in --precise and --carry so does a rebuilt embedded bundle of the
// binary's own package.
func TestAffectedSelectsExecBuilders(t *testing.T) {
	for _, tool := range []string{"git", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not on PATH")
		}
	}
	root := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write("go.mod", "module example.com/m\n\ngo 1.21\n")
	write("lib/lib.go", "package lib\n\nfunc F() int { return 1 }\n")
	write("cmd/tool/main.go", "package main\n\nimport (\n\t_ \"embed\"\n\n\t\"example.com/m/lib\"\n)\n\n//go:embed webapp/dist/app.js\nvar app string\n\nfunc main() { _ = lib.F(); _ = app }\n")
	write("cmd/tool/webapp/dist/app.js", "1\n")
	write("e2e/e2e.go", "package e2e\n")
	write("e2e/e2e_test.go", "package e2e\n\nimport (\n\t\"os/exec\"\n\t\"testing\"\n)\n\nfunc TestBuild(t *testing.T) {\n\tgobin := \"go\"\n\t_ = exec.Command(gobin, \"build\", \"-o\", t.TempDir(), \"./cmd/tool\")\n}\n")
	write("other/other.go", "package other\n")
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "base")
	base := git("rev-parse", "HEAD")

	write("lib/lib.go", "package lib\n\nfunc F() int { return 2 }\n")
	git("commit", "-q", "-am", "lib change")
	libHead := git("rev-parse", "HEAD")
	write("cmd/tool/webapp/dist/app.js", "2\n")
	git("commit", "-q", "-am", "bundle change")
	bundleHead := git("rev-parse", "HEAD")

	for _, m := range []affectedMode{affectedPush, affectedPrecise, affectedCarry} {
		got, err := affected(root, "example.com/m", base, libHead, m)
		if err != nil {
			t.Fatal(err)
		}
		if !contains(got, "e2e") || contains(got, "other") {
			t.Errorf("mode %d, a lib change: got %v, want e2e (it builds cmd/tool, which imports lib) and not other", m, got)
		}
	}
	for _, m := range []affectedMode{affectedPrecise, affectedCarry} {
		got, err := affected(root, "example.com/m", libHead, bundleHead, m)
		if err != nil {
			t.Fatal(err)
		}
		if !contains(got, "e2e") {
			t.Errorf("mode %d, a bundle change: got %v, want e2e (the bundle is in the binary it builds)", m, got)
		}
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
