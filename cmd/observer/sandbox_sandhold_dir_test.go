//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// TestSandholdCardReadsTheDirConnectWrote: with a custom [observer] db_path
// the connection lives beside that database (where connect writes it and the
// runtime reads it), and the dashboard card reads it there, not from
// ~/.observer.
func TestSandholdCardReadsTheDirConnectWrote(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	saved, savedEnv := sandholdKeystoreOpen, sandholdLookupEnv
	sandholdKeystoreOpen = func(observerDir string) keystore.Store {
		return keystore.NewFileStore(sandhold.KeystoreService, hostedCredDir(observerDir))
	}
	sandholdLookupEnv = func(string) (string, bool) { return "", false }
	t.Cleanup(func() { sandholdKeystoreOpen, sandholdLookupEnv = saved, savedEnv })

	custom := filepath.Join(home, "elsewhere")
	cfgPath := filepath.Join(home, "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[observer]\ndb_path = \""+filepath.ToSlash(filepath.Join(custom, "observer.db"))+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deps, err := sandholdDefaultDeps(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if deps.observerDir != custom {
		t.Fatalf("connect writes under %q, want the db_path's dir %q", deps.observerDir, custom)
	}
	if err := sandholdSaveConnection(deps.observerDir, sandhold.Connection{URL: "https://node.example.com"}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	sandholdPlaceHandler(w, httptest.NewRequest(http.MethodGet, "/api/terminal/sandbox/sandhold", nil), cfgPath)
	var v sandholdPlaceView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || w.Code != http.StatusOK {
		t.Fatalf("place: %d %s", w.Code, w.Body.String())
	}
	if !v.Connected || v.Node != "https://node.example.com" {
		t.Fatalf("the card reads another directory than connect wrote: %+v", v)
	}
}

// TestSandholdSaveAndForgetDropTheProbeCache: connecting and disconnecting
// make the next sandbox probe read the row again at once.
func TestSandholdSaveAndForgetDropTheProbeCache(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	saved := sandholdKeystoreOpen
	sandholdKeystoreOpen = func(observerDir string) keystore.Store {
		return keystore.NewFileStore(sandhold.KeystoreService, hostedCredDir(observerDir))
	}
	t.Cleanup(func() { sandholdKeystoreOpen = saved })
	dir := t.TempDir()
	g := sandboxProbeGeneration()
	if err := sandholdSaveConnection(dir, sandhold.Connection{URL: "https://node.example.com"}); err != nil {
		t.Fatal(err)
	}
	if sandboxProbeGeneration() == g {
		t.Error("a saved connection left the probe cache in place")
	}
	g = sandboxProbeGeneration()
	if err := sandholdForget(dir); err != nil {
		t.Fatal(err)
	}
	if sandboxProbeGeneration() == g {
		t.Error("a forgotten connection left the probe cache in place")
	}
}
