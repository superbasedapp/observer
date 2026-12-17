package superbased

// The no-bloat gate (collector-cases.json install_weight, the go row): the
// core may not grow a dependency, and a program that only calls Init stays
// within max_bytes. The add-on's half is in sdk/go/apm.

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// installWeightRow is the go row of install_weight.
type installWeightRow struct {
	Method   string   `json:"method"`
	MaxCount int      `json:"max_count"`
	MaxBytes int64    `json:"max_bytes"`
	Allowed  []string `json:"allowed"`
	Addon    []string `json:"addon_allowed"`
}

// goTool runs the go command on PATH in dir; it skips the test when there
// is none.
func goTool(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	bin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command on PATH")
	}
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// depModules is the modules that provide the non-standard packages pkg
// imports (the main module left out).
func depModules(t *testing.T, dir, pkg string) []string {
	t.Helper()
	out := goTool(t, dir, nil, "list", "-deps", "-f",
		"{{if not .Standard}}{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}{{end}}", pkg)
	seen := map[string]bool{}
	var mods []string
	for _, l := range strings.Fields(out) {
		if !seen[l] {
			seen[l] = true
			mods = append(mods, l)
		}
	}
	sort.Strings(mods)
	return mods
}

func TestInstallWeightCore(t *testing.T) {
	row := colField[installWeightRow](t, "install_weight", "go")
	if testing.Short() {
		t.Skip("builds two programs; not in -short")
	}
	mods := depModules(t, ".", ".")
	for _, m := range mods {
		if !slices.Contains(row.Allowed, m) {
			t.Errorf("the core depends on %s, which install_weight.go.allowed does not list", m)
		}
	}
	if len(mods) > row.MaxCount {
		t.Errorf("the core depends on %d modules, more than max_count %d: %v", len(mods), row.MaxCount, mods)
	}

	// The size: a program that only calls Init (destination local,
	// discovery off) minus an empty program.
	core, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(tmp, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sum, err := os.ReadFile("go.sum")
	if err != nil {
		t.Fatal(err)
	}
	write("go.sum", string(sum))
	write("go.mod", "module sbweight\n\ngo 1.25.0\n\nrequire github.com/superbasedapp/observer/sdk/go v0.0.0\n\n"+
		"replace github.com/superbasedapp/observer/sdk/go => "+filepath.ToSlash(core)+"\n")
	write("init/main.go", `package main

import (
	"context"

	superbased "github.com/superbasedapp/observer/sdk/go"
)

func main() {
	off := false
	_, _ = superbased.Init(context.Background(), superbased.Options{Destination: superbased.DestinationLocal, Discover: &off})
}
`)
	write("empty/main.go", "package main\n\nfunc main() {}\n")
	env := []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOFLAGS=-mod=mod"}
	size := func(dir string) int64 {
		t.Helper()
		out := filepath.Join(tmp, dir+".bin")
		goTool(t, tmp, env, "build", "-trimpath", "-ldflags=-s -w", "-o", out, "./"+dir)
		fi, err := os.Stat(out)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	bytes := size("init") - size("empty")
	version := strings.TrimSpace(goTool(t, tmp, nil, "env", "GOVERSION"))
	t.Logf("core: %d modules, %d bytes (%s)", len(mods), bytes, version)
	if bytes > row.MaxBytes {
		t.Errorf("a program that only calls Init adds %s bytes, more than max_bytes %s", strconv.FormatInt(bytes, 10), strconv.FormatInt(row.MaxBytes, 10))
	}
}
