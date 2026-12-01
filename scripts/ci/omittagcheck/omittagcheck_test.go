package omittagcheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// tag is the fixture's one omit tag; the fixture's sbo-components stub
// reports one distro, so the script's set discovery runs as on the tree.
const tag = "sbo_omit_fx"

// base is the fixture module every case starts from. lib has a default and
// a tagged variant with the same API; user imports lib, deep imports user
// (lib only transitively), testonly imports lib from a test file only, and
// other imports none of them and carries a vet error, so it fails vet
// exactly when it is vetted.
var base = map[string]string{
	"go.mod": "module example.com/fx\n\ngo 1.22\n",
	"cmd/sbo-components/main.go": `package main

import (
	"fmt"
	"os"
)

func main() {
	switch os.Args[1] {
	case "distros":
		fmt.Println("fx")
	case "tags":
		fmt.Println("sbo_distro_fx")
	}
}
`,
	"lib/lib.go": `//go:build !sbo_omit_fx

package lib

type T struct{}

func (T) M() int { return 1 }

func F() int { return 1 }
`,
	"lib/lib_omit.go": `//go:build sbo_omit_fx

package lib

type T struct{}

func (T) M() int { return 0 }

func F() int { return 0 }
`,
	"user/user.go": `package user

import "example.com/fx/lib"

var X = lib.T{}

var V = lib.F()
`,
	"deep/deep.go": `package deep

import "example.com/fx/user"

var N = user.X.M()
`,
	"testonly/testonly.go": "package testonly\n",
	"testonly/x_test.go": `package testonly

import (
	"testing"

	"example.com/fx/lib"
)

func TestF(t *testing.T) { _ = lib.F() }
`,
	"other/other.go": `package other

import "fmt"

func P() { fmt.Printf("%d\n", "not a number") }
`,
}

// TestDifferingPackages runs the script's vet of the fixture's one set
// (--vet-only --only sbo_omit_fx, the gate's vet unit) over a variant of the
// base fixture per case.
func TestDifferingPackages(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("omit-tag-check.sh runs under bash on Linux and macOS")
	}
	for _, bin := range []string{"bash", "git", "go"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not on PATH", bin)
		}
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "omit-tag-check.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		files   map[string]string // overlaid on base; "" deletes
		env     []string
		wantOK  bool
		want    []string // substrings of the output
		notWant []string
	}{
		{
			// lib, user, deep and testonly differ under the tag; other
			// and the stub do not, so other's vet error is never reported.
			name:    "narrowed to the packages the tag reaches",
			wantOK:  true,
			want:    []string{"vet -tags " + tag + ": 4 package(s)"},
			notWant: []string{"other.go"},
		},
		{
			name:    "OMIT_TAG_VET_ALL=1 vets every package",
			env:     []string{"OMIT_TAG_VET_ALL=1"},
			wantOK:  false,
			want:    []string{"other/other.go", "FAIL vet -tags " + tag},
			notWant: []string{"package(s) whose build differs"},
		},
		{
			// A tagged API change breaks an untagged direct importer.
			name: "tagged API change breaks an untagged importer",
			files: map[string]string{
				"lib/lib_omit.go": "//go:build sbo_omit_fx\n\npackage lib\n\ntype T struct{}\n\nfunc (T) M() int { return 0 }\n\nfunc F(x int) int { return x }\n",
			},
			want: []string{"user/user.go", "FAIL vet -tags " + tag},
		},
		{
			// Only deep calls M; it reaches lib through user alone.
			name: "tagged API change breaks a transitive importer",
			files: map[string]string{
				"lib/lib_omit.go": "//go:build sbo_omit_fx\n\npackage lib\n\ntype T struct{}\n\nfunc F() int { return 0 }\n",
			},
			want:    []string{"deep/deep.go", "FAIL vet -tags " + tag},
			notWant: []string{"user/user.go"},
		},
		{
			name: "tagged API change breaks a test-only importer",
			files: map[string]string{
				"lib/lib_omit.go": "//go:build sbo_omit_fx\n\npackage lib\n\ntype T struct{}\n\nfunc (T) M() int { return 0 }\n\nfunc F(x int) int { return x }\n",
				"user/user.go":    "package user\n\nimport \"example.com/fx/lib\"\n\nvar X = lib.T{}\n",
			},
			want: []string{"testonly/x_test.go", "FAIL vet -tags " + tag},
		},
		{
			name: "vet error in a file only the tag compiles",
			files: map[string]string{
				"lib/lib_omit.go": "//go:build sbo_omit_fx\n\npackage lib\n\nimport \"fmt\"\n\ntype T struct{}\n\nfunc (T) M() int { return 0 }\n\nfunc F() int { fmt.Printf(\"%d\\n\", \"x\"); return 0 }\n",
			},
			want: []string{"lib/lib_omit.go", "FAIL vet -tags " + tag},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			repo := t.TempDir()
			files := map[string]string{}
			for k, v := range base {
				files[k] = v
			}
			for k, v := range c.files {
				files[k] = v
			}
			for name, body := range files {
				if body == "" {
					continue
				}
				writeFile(t, filepath.Join(repo, name), body)
			}
			src, err := os.ReadFile(script)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(repo, "scripts", "omit-tag-check.sh"), string(src))
			run(t, repo, nil, "git", "init", "-q")
			run(t, repo, nil, "git", "add", "-A")

			cmd := exec.Command("bash", "scripts/omit-tag-check.sh", "--vet-only", "--only", tag)
			cmd.Dir = repo
			cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=", "OMIT_TAG_VET_ALL=")
			cmd.Env = append(cmd.Env, c.env...)
			out, err := cmd.CombinedOutput()
			if ok := err == nil; ok != c.wantOK {
				t.Fatalf("exit ok = %v, want %v (err %v); output:\n%s", ok, c.wantOK, err, out)
			}
			for _, w := range c.want {
				if !strings.Contains(string(out), w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
			for _, w := range c.notWant {
				if strings.Contains(string(out), w) {
					t.Errorf("output has %q:\n%s", w, out)
				}
			}
		})
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, dir string, env []string, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}
