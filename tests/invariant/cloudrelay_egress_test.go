package invariant

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// cloudrelay_egress_test.go pins the egress posture of the sealed
// cloud-session relay (lane CCP-C; docs/cloud-sessions.md "Individual
// delivery through the sealed relay"; lanes cloud.session.relay and
// cloud.session.relaypull in egress_lanes_test.go; ledger CCPLUG-3):
//
//   - the node pull lane (internal/cloudrelayclient) is imported only by the
//     consent-gated internal/cloudgateway, and never holds the device
//     credential itself (no cloudcred / cloudpop import: internal/cloudclient
//     signs for it);
//   - the VM shipper (internal/cloudrelayship) is imported only by the
//     observer command;
//   - the pure core (internal/cloudrelay) and the pull orchestration
//     (internal/cloudrelaysvc) import no network package;
//   - the always-on daemon paths and the dashboard package never link either
//     network package, so a node that never turns the relay on cannot reach
//     it (the daemon only spawns `observer cloud relay pull`).

var relayImporters = map[string][]string{
	"internal/cloudrelayclient": {"internal/cloudgateway"},
	"internal/cloudrelayship":   {"cmd/observer"},
}

var relayPurePkgs = []string{"internal/cloudrelay", "internal/cloudrelaysvc"}

var relayDaemonEntries = []string{
	"internal/watcher",
	"internal/proxy",
	"internal/store",
	"internal/hook",
	"internal/intelligence/dashboard",
	"internal/cloudsession",
}

func TestCloudRelayImportersAllowListed(t *testing.T) {
	toolchainTest(t)
	sawClientImporter := false
	for _, line := range planGoList(t, "list", "-e", "-tags", "ccp_relay_seam", "-f", "{{.ImportPath}}{{range .Imports}} {{.}}{{end}}", "./...") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.HasPrefix(fields[0], modulePath) {
			continue
		}
		importer := strings.TrimPrefix(fields[0], modulePath)
		for _, imp := range fields[1:] {
			target := strings.TrimPrefix(imp, modulePath)
			allowed, ok := relayImporters[target]
			if !ok {
				continue
			}
			if _, hit := matchesCloudPkg(importer, allowed); !hit {
				t.Errorf("%s imports %s: only %v may", importer, target, allowed)
			}
			if target == "internal/cloudrelayclient" {
				sawClientImporter = true
			}
		}
		if importer == "internal/cloudrelayclient" {
			for _, imp := range fields[1:] {
				rel := strings.TrimPrefix(imp, modulePath)
				if rel == "internal/cloudcred" || rel == "internal/cloudpop" || rel == "internal/cloudclient" {
					t.Errorf("internal/cloudrelayclient imports %s: the device credential stays in internal/cloudclient", rel)
				}
			}
		}
		for _, p := range relayPurePkgs {
			if importer != p {
				continue
			}
			for _, imp := range fields[1:] {
				if len(networkImportsOf([]string{imp})) > 0 || imp == "os/exec" {
					t.Errorf("%s imports %s: the relay core and pull orchestration stay network-free", p, imp)
				}
			}
		}
	}
	if !sawClientImporter {
		t.Fatal("nothing imports internal/cloudrelayclient: the guard would be vacuous")
	}
}

func TestCloudRelayDaemonPathsCannotReachTheRelay(t *testing.T) {
	toolchainTest(t)
	repoRoot := filepath.Join("..", "..")
	for _, entry := range relayDaemonEntries {
		cmd := exec.Command("go", "list", "-deps", "-tags", "ccp_relay_seam", "./"+entry)
		cmd.Dir = repoRoot
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go list -deps ./%s: %v\n%s", entry, err, out)
		}
		sawSelf := false
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			rel := strings.TrimPrefix(strings.TrimSpace(line), modulePath)
			if rel == entry {
				sawSelf = true
			}
			if bad, hit := matchesCloudPkg(rel, []string{"internal/cloudrelayclient", "internal/cloudrelayship", "internal/cloudgateway"}); hit {
				t.Errorf("%s transitively imports %s: the daemon paths must never link the relay's network lanes", entry, bad)
			}
		}
		if !sawSelf {
			t.Fatalf("go list -deps ./%s did not list the package itself: the guard would be vacuous", entry)
		}
	}
}
