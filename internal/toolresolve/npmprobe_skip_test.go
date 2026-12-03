package toolresolve

import (
	"io/fs"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/integration"
)

// TestResolveNpmProbeRule walks the npm-probe table (daemon CPU lane,
// 2026-12-02): a spec that says npm never ships the binary never runs the
// probe (a Node process; on WSL a Windows node.exe), every other spec still
// does, and the PATH answer is the same either way.
func TestResolveNpmProbeRule(t *testing.T) {
	t.Parallel()
	gitBin := p("/usr/bin/git")
	cases := []struct {
		name       string
		spec       integration.BinaryResolveSpec
		wantProbes int
	}{
		{
			"git (NoNpmProbe) never probes",
			integration.BinaryResolveSpec{Names: integration.BinaryNames{Unix: []string{"git"}}, NoNpmProbe: true},
			0,
		},
		{
			"a tool row (zero value) still probes",
			integration.BinaryResolveSpec{Names: integration.BinaryNames{Unix: []string{"git"}}},
			1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probes := 0
			ff := fakeFS{files: map[string]fs.FileMode{gitBin: exeMode}}
			env := ff.env(Env{
				GOOS: "linux", Home: p("/home/u"), ProcessPath: []string{p("/usr/bin")},
				NpmPrefix: func() (string, error) { probes++; return p("/opt/npm"), nil },
			})
			r := Resolve(tc.spec, env)
			if r.Bin != gitBin {
				t.Fatalf("bin = %q, want %q", r.Bin, gitBin)
			}
			if probes != tc.wantProbes {
				t.Fatalf("npm probes = %d, want %d", probes, tc.wantProbes)
			}
		})
	}
}
