package invariant

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// security_secret_check_egress_test.go is the dedicated pin of the
// security.secret-check lane (egress_lanes_test.go; security gap closure
// plan lane S9): the sender, internal/seclivenessnet, which carries a
// secret read again from a file to the key's own issuer, is linked only
// into the cmd layer: never into the daemon's always-on paths (the watcher,
// the proxy, the store, the hook), the dashboard, the MCP server, the push
// loop, the pure table or the accept record. Every check starts from a
// person's command or click.

var securitySecretCheckLane = "internal/seclivenessnet"

var securitySecretCheckForbiddenEntries = []string{
	"internal/watcher",
	"internal/proxy",
	"internal/store",
	"internal/hook",
	"internal/hookctx",
	"internal/secsvc",
	"internal/secscan",
	"internal/secliveness",
	"internal/secliveness/checkconsent",
	"internal/intelligence/dashboard",
	"internal/dashapi",
	"internal/orgclient",
	"internal/mcp",
}

func TestEgressSecuritySecretCheckNotLinkedByDaemonPaths(t *testing.T) {
	toolchainTest(t)
	root := filepath.Join("..", "..")
	for _, entry := range securitySecretCheckForbiddenEntries {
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
				if rel == securitySecretCheckLane {
					t.Errorf("%s transitively imports %s: the secret check is linked only into the cmd layer", entry, securitySecretCheckLane)
				}
			}
			if !self {
				t.Fatalf("go list -deps ./%s did not list the package itself; the guard would be vacuous", entry)
			}
		})
	}
}

// TestEgressSecuritySecretCheckImporters: only cmd/observer imports the
// sender.
func TestEgressSecuritySecretCheckImporters(t *testing.T) {
	toolchainTest(t)
	pkgs := moduleImports(t, "")
	for pkg, imports := range pkgs {
		for _, imp := range imports {
			if imp == modulePath+securitySecretCheckLane && pkg != "cmd/observer" {
				t.Errorf("%s imports %s; only cmd/observer may", pkg, securitySecretCheckLane)
			}
		}
	}
}
