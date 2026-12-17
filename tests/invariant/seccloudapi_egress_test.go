package invariant

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// seccloudapi_egress_test.go is the dedicated pin of the security.cloud.api
// lane (egress_lanes_test.go; ledger SECCLOUD-2 and SHR-3): the network seam
// of Observer's own cloud checks, internal/seccloudapinet, is linked only
// into the cmd layer, where a scan runs on a person's Scan or `observer
// security cloud scan`. The always-on daemon paths, the pure checker and the
// dashboard's route layer never link it, so no timer, daemon start, org push
// or config change can reach a cloud API.

var cloudAPILane = "internal/seccloudapinet"

var cloudAPIForbiddenEntries = []string{
	"internal/watcher",
	"internal/proxy",
	"internal/store",
	"internal/hook",
	"internal/orgclient",
	"internal/prowlerinstall",
	"internal/seccloud",
	"internal/seccloudapi",
	"internal/secfix",
	"internal/dashapi",
	"internal/intelligence/dashboard",
}

// TestEgressCloudAPINotLinkedByDaemonPaths: none of the always-on or pure
// entries transitively imports the lane.
func TestEgressCloudAPINotLinkedByDaemonPaths(t *testing.T) {
	toolchainTest(t)
	root := filepath.Join("..", "..")
	for _, entry := range cloudAPIForbiddenEntries {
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
				if rel == cloudAPILane {
					t.Errorf("%s transitively imports %s: the cloud API lane is linked only into the cmd layer", entry, cloudAPILane)
				}
			}
			if !self {
				t.Fatalf("go list -deps ./%s did not list the package itself; the guard would be vacuous", entry)
			}
		})
	}
}

// TestEgressCloudAPIImporters: only cmd/observer imports the lane, and it
// does (so the lane row is live, not planned).
func TestEgressCloudAPIImporters(t *testing.T) {
	toolchainTest(t)
	pkgs := moduleImports(t, "")
	importedByCmd := false
	for pkg, imports := range pkgs {
		for _, imp := range imports {
			if imp != modulePath+cloudAPILane {
				continue
			}
			if pkg != "cmd/observer" {
				t.Errorf("%s imports %s; only cmd/observer may", pkg, cloudAPILane)
			}
			importedByCmd = true
		}
	}
	if !importedByCmd {
		t.Errorf("cmd/observer does not import %s; the guard would be vacuous", cloudAPILane)
	}
}

// TestEgressCloudAPIAbsentWithoutTheModule: a build without cloud checks
// does not link the lane at all.
func TestEgressCloudAPIAbsentWithoutTheModule(t *testing.T) {
	toolchainTest(t)
	for _, tags := range []string{"sbo_omit_security_cloud", "sbo_omit_security"} {
		t.Run(tags, func(t *testing.T) {
			cmd := exec.Command("go", "list", "-deps", "-tags", tags, "./cmd/observer")
			cmd.Dir = filepath.Join("..", "..")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("go list -deps -tags %s ./cmd/observer: %v\n%s", tags, err, out)
			}
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				if strings.TrimPrefix(strings.TrimSpace(line), modulePath) == cloudAPILane {
					t.Errorf("-tags %s still links %s", tags, cloudAPILane)
				}
			}
		})
	}
}
