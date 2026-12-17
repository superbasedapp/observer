package apm

// The add-on's half of the no-bloat gate (collector-cases.json
// install_weight, the go row): the modules the add-on adds over the core are
// on addon_allowed, the add-on keeps the core's OpenTelemetry versions, and
// the core's go.mod requires none of the add-on's modules.

import (
	"encoding/json"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"testing"
)

// installWeightRow is the go row of install_weight.
type installWeightRow struct {
	Allowed []string `json:"allowed"`
	Addon   []string `json:"addon_allowed"`
}

// goTool runs the go command on PATH in dir; it skips the test when there
// is none.
func goTool(t *testing.T, dir string, args ...string) string {
	t.Helper()
	bin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command on PATH")
	}
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// depModules is the modules that provide the non-standard packages pkg
// imports, the main module left out.
func depModules(t *testing.T, dir, pkg string) []string {
	t.Helper()
	out := goTool(t, dir, "list", "-deps", "-f",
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

// moduleVersion is the version of module mod the build in dir selects.
func moduleVersion(t *testing.T, dir, mod string) string {
	t.Helper()
	return strings.TrimSpace(goTool(t, dir, "list", "-m", "-f", "{{.Version}}", mod))
}

func TestInstallWeightAddon(t *testing.T) {
	row := colField[installWeightRow](t, "install_weight", "go")
	const core = "github.com/superbasedapp/observer/sdk/go"

	coreMods := depModules(t, ".", core)
	added := []string{}
	for _, m := range depModules(t, ".", ".") {
		if !slices.Contains(coreMods, m) {
			added = append(added, m)
		}
	}
	t.Logf("the add-on adds %d modules over the core: %v", len(added), added)
	for _, m := range added {
		if !slices.Contains(row.Addon, m) {
			t.Errorf("the add-on depends on %s, which install_weight.go.addon_allowed does not list", m)
		}
	}

	// The add-on never moves the core's OpenTelemetry train.
	for _, mod := range []string{"go.opentelemetry.io/otel", "go.opentelemetry.io/otel/sdk", "go.opentelemetry.io/otel/trace"} {
		if a, c := moduleVersion(t, ".", mod), moduleVersion(t, "..", mod); a != c {
			t.Errorf("%s: the add-on selects %s, the core %s", mod, a, c)
		}
	}

	// The core's go.mod requires none of the add-on's modules.
	var gomod struct {
		Require []struct{ Path string }
	}
	if err := json.Unmarshal([]byte(goTool(t, "..", "mod", "edit", "-json")), &gomod); err != nil {
		t.Fatal(err)
	}
	for _, r := range gomod.Require {
		if slices.Contains(row.Addon, r.Path) && !slices.Contains(row.Allowed, r.Path) {
			t.Errorf("the core's go.mod requires %s, an add-on module", r.Path)
		}
	}
}
