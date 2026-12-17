package invariant

import (
	"strings"
	"testing"
)

// secassess_apitest_egress_test.go pins the egress posture of the API access
// tests (lane A5 of the security gap closure plan, ledger row SECASSESS-API-1;
// the lane row is security.assess.apitest in egress_lanes_test.go). It reuses the
// helpers of secassess_llmrt_egress_test.go (the same module, the same two
// methods):
//
//   - internal/secassessapinet is the ONLY package of the API access test that
//     dials. The pure core (internal/secassessapi), the account store
//     (internal/secassessaccounts), the service and the dashboard link no
//     network package of their own;
//   - the always-on daemon paths (watcher, proxy, store, hook) never link the
//     sender, so a node that never starts an API access test cannot call out;
//   - only the observer command imports the sender, which it hands to the
//     dashboard as an injected function;
//   - the test's public packages import none of the private-only or data-plane
//     packages, so the public tree builds without them.

// The packages of the API access test this file names.
const (
	secassessAPINetPkg   = "internal/secassessapinet"
	secassessAPICorePkg  = "internal/secassessapi"
	secassessAPIAcctsPkg = "internal/secassessaccounts"
)

// secassessAPIPublic are the packages of the test that ship in the public tree.
var secassessAPIPublic = []string{secassessAPICorePkg, secassessAPIAcctsPkg, secassessAPINetPkg}

// TestSecassessAPITestEgressDaemonPathsCannotReachSender: none of the always-on
// daemon packages transitively imports the sender.
func TestSecassessAPITestEgressDaemonPathsCannotReachSender(t *testing.T) {
	for _, entry := range secassessDaemonEntries {
		deps := secassessGoList(t, "list", "-deps", "./"+entry)
		sawSelf := false
		for _, pkg := range deps {
			rel := strings.TrimPrefix(pkg, modulePath)
			if rel == entry {
				sawSelf = true
			}
			if secassessUnder(rel, secassessAPINetPkg) {
				t.Errorf("%s transitively imports %s: the always-on daemon paths must never link the API access test's sender", entry, rel)
			}
		}
		if !sawSelf {
			t.Fatalf("go list -deps ./%s did not include itself: the guard would be vacuous", entry)
		}
	}
}

// TestSecassessAPITestEgressImporters: the only importers of the sender are the
// observer command and the sender's own tests; the core, the account store, the
// service and the dashboard do not import it.
func TestSecassessAPITestEgressImporters(t *testing.T) {
	allowed := []string{"cmd/observer", secassessAPINetPkg}
	files := secassessAllModuleFiles(t)
	for _, f := range files {
		// The one test of the dashboard package that drives the real sender end to
		// end (opt-in, OBSERVER_SECASSESS_API_E2E=1) is the single exception: a
		// _test.go file is in no binary, and it needs the sender the command wires.
		e2e := f.Test && f.Dir == "internal/intelligence/dashboard" && f.Name == "security_assess_apitest_e2e_test.go"
		for _, imp := range f.Imports {
			if e2e {
				continue
			}
			if !secassessUnder(imp, secassessAPINetPkg) {
				continue
			}
			if _, ok := secassessUnderAny(f.Dir, allowed); ok {
				continue
			}
			t.Errorf("%s/%s imports %s: only the observer command may (the dashboard takes the sender as an injected function)", f.Dir, f.Name, imp)
		}
	}
	never := append([]string{"internal/secassess", "internal/secassesssvc", "internal/intelligence/dashboard", "internal/dashapi"}, secassessAPICorePkg, secassessAPIAcctsPkg)
	for _, f := range files {
		if _, ok := secassessUnderAny(f.Dir, never); !ok {
			continue
		}
		if f.Test && f.Dir == "internal/intelligence/dashboard" && f.Name == "security_assess_apitest_e2e_test.go" {
			continue // see above: the one end-to-end test file
		}
		for _, imp := range f.Imports {
			if secassessUnder(imp, secassessAPINetPkg) {
				t.Errorf("%s/%s must not import %s", f.Dir, f.Name, imp)
			}
		}
	}
}

// TestSecassessAPITestEgressPublicTree: no file of the API access test's public
// packages (tests included) imports a private-only or data-plane package, and
// none of the packages the public tree drops is in their dependency closure.
func TestSecassessAPITestEgressPublicTree(t *testing.T) {
	files, err := secassessScan(repoRoot(t), secassessAPIPublic)
	if err != nil {
		t.Fatalf("scan the API access test's public packages: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("no file of the API access test's public packages was found: the guard would be vacuous")
	}
	for _, f := range files {
		for _, imp := range f.Imports {
			if bad, hit := secassessUnderAny(imp, secassessForbiddenImports); hit {
				t.Errorf("%s/%s imports %s (under %s): the public tree drops or must not link it", f.Dir, f.Name, imp, bad)
			}
		}
	}
	args := []string{"list", "-deps", "-f", "{{.ImportPath}}"}
	for _, p := range secassessAPIPublic {
		args = append(args, "./"+p)
	}
	sawCore := false
	for _, pkg := range secassessGoList(t, args...) {
		rel := strings.TrimPrefix(pkg, modulePath)
		if rel == secassessAPICorePkg {
			sawCore = true
		}
		if bad, hit := secassessUnderAny(rel, secassessDroppedByRelease); hit {
			t.Errorf("the API access test's public packages transitively import %s (under %s): the public tree drops it", rel, bad)
		}
	}
	if !sawCore {
		t.Fatalf("the dependency closure does not include %s: the guard would be vacuous", secassessAPICorePkg)
	}
}

// TestSecassessAPITestEgressOnlySenderDials: the pure core links no package that
// opens a connection, terminates TLS or runs a process, directly or through
// anything it imports, on the host and on the other OSs the release builds for.
func TestSecassessAPITestEgressOnlySenderDials(t *testing.T) {
	for _, goos := range []string{"", "windows", "darwin"} {
		pkg := secassessAPICorePkg
		sawSelf := false
		for _, dep := range secassessGoListOS(t, goos, "list", "-deps", "-f", "{{.ImportPath}}", "./"+pkg) {
			if strings.TrimPrefix(dep, modulePath) == pkg {
				sawSelf = true
			}
			for _, bad := range secassessNetworkStd {
				if dep == bad {
					t.Errorf("%s (GOOS=%q) transitively links %s: only %s may open connections or run processes for the API access test", pkg, goos, bad, secassessAPINetPkg)
				}
			}
		}
		if !sawSelf {
			t.Fatalf("go list -deps ./%s (GOOS=%q) did not include itself: the guard would be vacuous", pkg, goos)
		}
	}
}
