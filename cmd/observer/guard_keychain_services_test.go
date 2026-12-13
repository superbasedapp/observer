package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/aigwadmin"
	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestGuardKeychainServicesMatchTheStores pins the guard's R-165 keychain
// row to the keystore services the credential stores really use: the
// organization admin API token (internal/aigwadmin), the org console
// session (orgconsole_sessionstore.go) and the staff console session
// (cmd/observer-cloud/staffsessionstore.go). A store that renames its
// service without the guard row following would leave its keychain item
// readable by an agent, so this fails first.
func TestGuardKeychainServicesMatchTheStores(t *testing.T) {
	guarded := policy.KeychainServices()
	// V1492-GUARD-38 ruling (a): every service of internal/keystore's one
	// service table is held, so a service added there without the guard's
	// table following fails here.
	for _, svc := range keystore.ServiceNames() {
		if !slices.Contains(guarded, svc) {
			t.Errorf("the guard's keychain row does not name the keystore service %q (internal/keystore/services.go); add it to internal/policy observerKeychainServices", svc)
		}
	}
	for _, want := range []struct{ what, service string }{
		{"the organization admin API token", aigwadmin.KeystoreService},
		{"the org console session", orgConsoleSessionKeystoreService},
	} {
		if !slices.Contains(guarded, want.service) {
			t.Errorf("the guard's keychain row does not name %s's service %q (it names %q)", want.what, want.service, guarded)
		}
	}

	// The staff console session belongs to the observer-cloud binary,
	// whose package this test cannot import, so its constant is read from
	// the source.
	src, err := os.ReadFile(filepath.Join("..", "observer-cloud", "staffsessionstore.go"))
	if err != nil {
		t.Fatalf("read the staff session store: %v", err)
	}
	m := regexp.MustCompile(`(?m)^const staffSessionKeystoreService = "([^"]+)"`).FindSubmatch(src)
	if m == nil {
		t.Fatal("cmd/observer-cloud/staffsessionstore.go no longer declares staffSessionKeystoreService as a string constant; point this test at where the staff session's keystore service lives")
	}
	if !slices.Contains(guarded, string(m[1])) {
		t.Errorf("the guard's keychain row does not name the staff console session's service %q (it names %q)", m[1], guarded)
	}
}
