package invariant

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// prowlerget_egress_test.go is the dedicated pin of the
// security.cloud.prowler.get lane (egress_lanes_test.go; ledger
// PROWLER-INSTALL-1 and SHR-3): the download client of Observer's own
// Prowler install, internal/prowlerget, is linked only into the cmd layer,
// where the install runs on a person's Install Prowler or `observer security
// cloud install-prowler`. The always-on daemon paths, the pure install
// planner and the dashboard's route layer never link it, so no timer, daemon
// start, org push or config change can start a download.

var prowlerGetLane = "internal/prowlerget"

var prowlerGetForbiddenEntries = []string{
	"internal/watcher",
	"internal/proxy",
	"internal/store",
	"internal/hook",
	"internal/orgclient",
	"internal/prowlerinstall",
	"internal/seccloud",
	"internal/secfix",
	"internal/dashapi",
	"internal/intelligence/dashboard",
}

// TestEgressProwlerGetNotLinkedByDaemonPaths: none of the always-on or pure
// entries transitively imports the lane.
func TestEgressProwlerGetNotLinkedByDaemonPaths(t *testing.T) {
	toolchainTest(t)
	root := filepath.Join("..", "..")
	for _, entry := range prowlerGetForbiddenEntries {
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
				if rel == prowlerGetLane {
					t.Errorf("%s transitively imports %s: the Prowler install's download lane is linked only into the cmd layer", entry, prowlerGetLane)
				}
			}
			if !self {
				t.Fatalf("go list -deps ./%s did not list the package itself; the guard would be vacuous", entry)
			}
		})
	}
}

// TestEgressProwlerGetImporters: only cmd/observer imports the lane, and it
// does (so the lane row is live, not planned).
func TestEgressProwlerGetImporters(t *testing.T) {
	toolchainTest(t)
	pkgs := moduleImports(t, "")
	importedByCmd := false
	for pkg, imports := range pkgs {
		for _, imp := range imports {
			if imp != modulePath+prowlerGetLane {
				continue
			}
			if pkg != "cmd/observer" {
				t.Errorf("%s imports %s; only cmd/observer may", pkg, prowlerGetLane)
			}
			importedByCmd = true
		}
	}
	if !importedByCmd {
		t.Errorf("cmd/observer does not import %s; the guard would be vacuous", prowlerGetLane)
	}
}

// TestEgressProwlerGetAbsentWithoutTheModule: a build without cloud checks
// does not link the lane at all.
func TestEgressProwlerGetAbsentWithoutTheModule(t *testing.T) {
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
				if strings.TrimPrefix(strings.TrimSpace(line), modulePath) == prowlerGetLane {
					t.Errorf("-tags %s still links %s", tags, prowlerGetLane)
				}
			}
		})
	}
}
