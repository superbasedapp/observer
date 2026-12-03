package cloudcred

import (
	"errors"
	"path/filepath"
	"testing"
)

// TestFileStoreSignInRecordIsHostScopedAndCleared pins the sign-in record's
// storage rules: per host like the API token, absent until written, and gone
// after Clear (a sign-out must not leave a stale "browser-connected" note).
func TestFileStoreSignInRecordIsHostScopedAndCleared(t *testing.T) {
	if !fileFallbackSecure() {
		t.Skip("the 0600 file fallback is unix-only; Windows fails closed instead (fileFallbackSecure)")
	}
	dir := filepath.Join(t.TempDir(), "cloud-cred")
	prod := &fileStore{dir: dir, host: testProdHost}
	staging := &fileStore{dir: dir, host: "staging-cloud.superbased.app"}

	if _, err := prod.LoadSignInRecord(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LoadSignInRecord empty = %v, want ErrNotFound", err)
	}
	if err := prod.SaveSignInRecord(`{"kind":"browser_connect"}`); err != nil {
		t.Fatalf("SaveSignInRecord: %v", err)
	}
	if got, err := prod.LoadSignInRecord(); err != nil || got != `{"kind":"browser_connect"}` {
		t.Fatalf("LoadSignInRecord = %q, %v", got, err)
	}
	if _, err := staging.LoadSignInRecord(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("staging sees production's record: %v", err)
	}
	if err := prod.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, err := prod.LoadSignInRecord(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LoadSignInRecord after Clear = %v, want ErrNotFound", err)
	}
}

// TestFailClosedStoreStoresNoSignInRecord: the fail-closed store refuses the
// record like every other write.
func TestFailClosedStoreStoresNoSignInRecord(t *testing.T) {
	var s failClosedStore
	if err := s.SaveSignInRecord("{}"); !errors.Is(err, ErrInsecureFallbackUnavailable) {
		t.Fatalf("SaveSignInRecord = %v", err)
	}
	if _, err := s.LoadSignInRecord(); !errors.Is(err, ErrInsecureFallbackUnavailable) {
		t.Fatalf("LoadSignInRecord = %v", err)
	}
}

// TestSignInRecordNameIsScoped extends the record-name table.
func TestSignInRecordNameIsScoped(t *testing.T) {
	if got := recordName(recSignIn, testProdHost); got != recSignIn+"@"+testProdHost {
		t.Fatalf("recordName(sign-in) = %q", got)
	}
}

// TestFileStoreClearWorkOSRefresh (review M2): a browser sign-in removes this
// host's WorkOS refresh, and the legacy unscoped one the scoped read would
// adopt, and nothing else: the API token, the device key and another host's
// refresh stay.
func TestFileStoreClearWorkOSRefresh(t *testing.T) {
	if !fileFallbackSecure() {
		t.Skip("the 0600 file fallback is unix-only; Windows fails closed instead (fileFallbackSecure)")
	}
	dir := filepath.Join(t.TempDir(), "cloud-cred")
	prod := &fileStore{dir: dir, host: testProdHost}
	staging := &fileStore{dir: dir, host: "staging-cloud.superbased.app"}
	for _, s := range []*fileStore{prod, staging} {
		if err := s.SaveWorkOSRefresh("refresh-" + s.host); err != nil {
			t.Fatal(err)
		}
	}
	if err := prod.SaveAPIToken("tok"); err != nil {
		t.Fatal(err)
	}
	legacy := &fileStore{dir: dir}
	if err := legacy.write(recWorkOSRefresh, []byte("legacy-refresh")); err != nil {
		t.Fatal(err)
	}
	if err := prod.ClearWorkOSRefresh(); err != nil {
		t.Fatalf("ClearWorkOSRefresh: %v", err)
	}
	if _, err := prod.LoadWorkOSRefresh(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("refresh after the clear = %v, want ErrNotFound (no legacy re-adoption)", err)
	}
	if got, err := staging.LoadWorkOSRefresh(); err != nil || got != "refresh-"+staging.host {
		t.Fatalf("another host's refresh = %q, %v", got, err)
	}
	if got, err := prod.LoadAPIToken(); err != nil || got != "tok" {
		t.Fatalf("API token = %q, %v", got, err)
	}
	if err := prod.ClearWorkOSRefresh(); err != nil {
		t.Fatalf("a second clear (nothing stored) = %v", err)
	}
	var fc failClosedStore
	if err := fc.ClearWorkOSRefresh(); err != nil {
		t.Fatalf("fail-closed ClearWorkOSRefresh = %v", err)
	}
}
