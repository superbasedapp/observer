package orgclient

import (
	"path/filepath"
	"testing"

	keyring "github.com/zalando/go-keyring"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/keystore"
)

// TestOpenAdoptsPreNamespaceRecords (2026-11-02): a node in a home other than
// the account's own that enrolled before the keychain home namespacing keeps
// its bearer and keys under the unsuffixed service name. Opening its stores
// carries them forward when the keychain_id is the home's own, so it stays
// enrolled; under the default keychain_id, shared with the account's own
// home, nothing is taken.
func TestOpenAdoptsPreNamespaceRecords(t *testing.T) {
	for _, tc := range []struct {
		name     string
		service  string
		enrolled bool
	}{
		{"home-specific keychain_id", "sbo-org-bearer-test-node", true},
		{"default keychain_id", config.DefaultKeychainID, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyring.MockInit()
			t.Setenv("HOME", filepath.Join(t.TempDir(), "node"))
			t.Setenv("USERPROFILE", filepath.Join(t.TempDir(), "node"))
			if keystore.HomeTag() == "" {
				t.Skip("this host resolves the test home as the account's own")
			}
			// What a build before the namespacing stored.
			for rec, v := range map[string]string{recBearer: "old-bearer", recAgentAccessKey: "old-access"} {
				if err := keyring.Set(tc.service, rec, v); err != nil {
					t.Fatal(err)
				}
			}

			dir := t.TempDir()
			st := OpenBearerStore(tc.service, dir, quietLogger())
			bearer, err := st.LoadBearer()
			if tc.enrolled != (err == nil && bearer == "old-bearer") {
				t.Fatalf("LoadBearer = %q, %v; want enrolled=%v", bearer, err, tc.enrolled)
			}
			if _, err := OpenAgentAccessKeyStoreIn(tc.service, dir, quietLogger()); err != nil {
				t.Fatal(err)
			}
			if _, err := keystore.KeyringGet(tc.service, recAgentAccessKey); tc.enrolled != (err == nil) {
				t.Errorf("namespaced agent-access key present = %v, want %v", err == nil, tc.enrolled)
			}
			if v, err := keyring.Get(tc.service, recBearer); err != nil || v != "old-bearer" {
				t.Errorf("unsuffixed bearer = %q, %v; want it kept", v, err)
			}
		})
	}
}
