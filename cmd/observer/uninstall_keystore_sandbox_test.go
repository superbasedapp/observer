//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"slices"
	"testing"
)

// The source scan (tests/sourcescan KeystoreServices) finds every declared
// keychain service, the sandbox drivers' among them, so this comparison
// runs where the sandbox is built and the sandbox seam
// (uninstall_keystore_sandbox.go) is filled.

// TestObserverKeystoreServicesAreListed: every keychain service name the
// source declares is in observerKeystoreServices, so uninstall removes it.
func TestObserverKeystoreServicesAreListed(t *testing.T) {
	seen := scanRecord(t, "keystore-services.tsv")
	if len(seen) < 6 {
		t.Fatalf("the scan record holds only %v", seen)
	}
	for _, row := range seen {
		svc, at := row[0], row[1]
		if !slices.Contains(staticKeystoreServices(), svc) {
			t.Errorf("%s (declared in %s) is not in observerKeystoreServices or a sandbox row's KeystoreServices", svc, at)
		}
	}
}
