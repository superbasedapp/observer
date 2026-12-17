package secassessaccounts

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/keystore"
)

// TestBackendNamesWhereTheTokensAre: a store over the owner-only file backend says
// "file", so the plan, the run record and the report never call it a keychain.
func TestBackendNamesWhereTheTokensAre(t *testing.T) {
	s := NewWith(keystore.NewFileStore(KeystoreService, t.TempDir()))
	if got := s.Backend(); got != "file" {
		t.Errorf("Backend = %q, want file", got)
	}
	if got := (&Store{}).Backend(); got != "" {
		t.Errorf("a store with no backend says %q, want nothing", got)
	}
}
