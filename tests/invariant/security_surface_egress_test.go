package invariant

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// security_surface_egress_test.go is the dedicated pin of the
// security.surface lane (egress_lanes_test.go; security gap closure lane
// C3): the Domains check's dialer, internal/secsurfacenet, is linked only
// into the cmd layer, never into the daemon's always-on paths (the
// watcher, the proxy, the store, the hook), the dashboard or the pure core:
// every run starts from a person.

var securitySurfaceLane = "internal/secsurfacenet"

var securitySurfaceForbiddenEntries = []string{
	"internal/watcher",
	"internal/proxy",
	"internal/store",
	"internal/hook",
	"internal/secsvc",
	"internal/secsurface",
	"internal/intelligence/dashboard",
	"internal/dashapi",
	"internal/orgclient",
	"internal/mcp",
}

func TestEgressSecuritySurfaceNotLinkedByDaemonPaths(t *testing.T) {
	toolchainTest(t)
	root := filepath.Join("..", "..")
	for _, entry := range securitySurfaceForbiddenEntries {
		t.Run(entry, func(t *testing.T) {
			cmd := exec.Command("go", "list", "-deps", "./"+entry)
			cmd.Dir = root
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("go list -deps ./%s: %v\n%s", entry, err, out)
			}
			self := false
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				rel := strings.TrimPrefix(strings.TrimSpace(line), modulePath)
				if rel == entry {
					self = true
				}
				if rel == securitySurfaceLane {
					t.Errorf("%s transitively imports %s: the Domains lane is linked only into the cmd layer", entry, securitySurfaceLane)
				}
			}
			if !self {
				t.Fatalf("go list -deps ./%s did not list the package itself; the guard would be vacuous", entry)
			}
		})
	}
}

// TestEgressSecuritySurfaceImporters: only cmd/observer imports the lane.
func TestEgressSecuritySurfaceImporters(t *testing.T) {
	toolchainTest(t)
	for pkg, imports := range moduleImports(t, "") {
		for _, imp := range imports {
			if imp == modulePath+securitySurfaceLane && pkg != "cmd/observer" {
				t.Errorf("%s imports %s; only cmd/observer may", pkg, securitySurfaceLane)
			}
		}
	}
}
