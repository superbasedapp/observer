package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// staffsessionstore_test.go: the staff device session's secrets live in the
// keystore, never in the session file (fork review CLD-2, MSC-1).

// useStaffKeystore points openStaffKeystore at s for the test.
func useStaffKeystore(t *testing.T, s keystore.Store) {
	t.Helper()
	orig := openStaffKeystore
	t.Cleanup(func() { openStaffKeystore = orig })
	openStaffKeystore = func(string) keystore.Store { return s }
}

func testStaffSession() staffSessionFile {
	return staffSessionFile{
		BaseURL: "https://staff.example", CookieName: "__Host-sbci-staff", Session: "sess-secret",
		CSRFToken: "csrf-secret", CSRFHeader: "X-SBCI-Staff-CSRF", StaffID: "s1", DisplayName: "Ops One", Role: "ops",
	}
}

func TestStaffSessionSecretsGoToTheKeystore(t *testing.T) {
	for _, tc := range []struct {
		name  string
		store func(t *testing.T) keystore.Store
	}{
		{"memory keychain", func(*testing.T) keystore.Store { return &keystore.MemStore{} }},
		{"owner-only file store", func(t *testing.T) keystore.Store {
			if !keystore.FileFallbackSecure() {
				t.Skip("this platform build has no verified file store; the login fails closed there (TestStaffSessionFailsClosed)")
			}
			dir := filepath.Join(t.TempDir(), "keys")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			return keystore.NewFileStore(staffSessionKeystoreService, dir)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ks := tc.store(t)
			useStaffKeystore(t, ks)
			path := filepath.Join(t.TempDir(), "cfg", staffSessionFileName)
			if err := writeStaffSession(path, testStaffSession()); err != nil {
				t.Fatalf("writeStaffSession: %v", err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "sess-secret") || strings.Contains(string(raw), "csrf-secret") {
				t.Fatalf("the session file holds a secret: %s", raw)
			}
			if runtime.GOOS != "windows" {
				if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
					t.Fatalf("session file mode %v %v, want 0600", st, err)
				}
			}
			got, err := readStaffSession(path)
			if err != nil || got.Session != "sess-secret" || got.CSRFToken != "csrf-secret" || got.DisplayName != "Ops One" {
				t.Fatalf("readStaffSession = %+v, %v", got, err)
			}
			if err := removeStaffSession(path, got); err != nil {
				t.Fatalf("removeStaffSession: %v", err)
			}
			if _, err := ks.Get(got.SecretRecord); !errors.Is(err, keystore.ErrNotFound) {
				t.Errorf("keystore record after remove: %v", err)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("session file after remove: %v", err)
			}
		})
	}
}

// TestStaffSessionFileStoreName: in the file store the secret's file is
// sbo-staff-session-v1.<record>, inside the guard's protected pattern
// **/sbo-staff-session-v1.* (internal/policy rules_staffconsole.go).
func TestStaffSessionFileStoreName(t *testing.T) {
	if !keystore.FileFallbackSecure() {
		t.Skip("no verified file store on this platform build")
	}
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	useStaffKeystore(t, keystore.NewFileStore(staffSessionKeystoreService, dir))
	path := filepath.Join(t.TempDir(), staffSessionFileName)
	if err := writeStaffSession(path, testStaffSession()); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, staffSessionKeystoreService+"."+staffSessionRecord(path))
	if _, err := os.Stat(want); err != nil {
		t.Fatalf("secret file %s: %v", want, err)
	}
}

// TestStaffSessionKeystoreFilesAreGuarded (v1.49.2 FORKFIX round 2, the
// review's M1 check over every secret this lane moved into a keystore file
// fallback): every file the staff login leaves in the keys directory is
// read-denied to an agent by R-115.
func TestStaffSessionKeystoreFilesAreGuarded(t *testing.T) {
	if !keystore.FileFallbackSecure() {
		t.Skip("no verified file store on this platform build")
	}
	home := t.TempDir()
	path := filepath.Join(home, ".config", "observer-cloud", staffSessionFileName)
	useStaffKeystore(t, keystore.NewFileStore(staffSessionKeystoreService, staffKeysDir(path)))
	if err := writeStaffSession(path, testStaffSession()); err != nil {
		t.Fatal(err)
	}
	e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: home})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	err = filepath.WalkDir(staffKeysDir(path), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		for _, ev := range []policy.Event{
			{Kind: policy.KindFileAccess, ActionType: "read_file", Target: p, Cwd: home, ProjectRoot: home},
			{Kind: policy.KindShellExec, ActionType: "run_command", Target: "cat " + p, Cwd: home, ProjectRoot: home},
		} {
			if v := e.Evaluate(ev); v.RuleID != "R-115" || v.Decision != policy.DecisionDeny {
				t.Errorf("%s %s: %s/%v, want R-115 deny", ev.ActionType, p, v.RuleID, v.Decision)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatalf("the file store wrote nothing under %s", staffKeysDir(path))
	}
}

// TestStaffSessionFailsClosed: with no safe keystore the login stores
// nothing at all, not a plain file.
func TestStaffSessionFailsClosed(t *testing.T) {
	useStaffKeystore(t, keystore.FailClosed())
	path := filepath.Join(t.TempDir(), staffSessionFileName)
	err := writeStaffSession(path, testStaffSession())
	if err == nil || !strings.Contains(err.Error(), "no safe place") {
		t.Fatalf("writeStaffSession = %v, want a refusal", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a session file was written: %v", err)
	}
}

// TestStaffSessionLegacyFileIsMoved: a file from before the keystore, with
// the secrets in it, still works and is rewritten without them.
func TestStaffSessionLegacyFileIsMoved(t *testing.T) {
	ks := &keystore.MemStore{}
	useStaffKeystore(t, ks)
	path := filepath.Join(t.TempDir(), staffSessionFileName)
	legacy, _ := json.Marshal(testStaffSession())
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readStaffSession(path)
	if err != nil || got.Session != "sess-secret" || got.CSRFToken != "csrf-secret" {
		t.Fatalf("readStaffSession(legacy) = %+v, %v", got, err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "sess-secret") || !strings.Contains(string(raw), "secret_record") {
		t.Fatalf("the legacy file was not moved: %s", raw)
	}
	if again, err := readStaffSession(path); err != nil || again.Session != "sess-secret" {
		t.Fatalf("read after the move = %+v, %v", again, err)
	}
}

// TestStaffSessionRefusals: a record that is gone, or that names another
// file, is a sign-in again, never a guess.
func TestStaffSessionRefusals(t *testing.T) {
	ks := &keystore.MemStore{}
	useStaffKeystore(t, ks)
	dir := t.TempDir()
	a := filepath.Join(dir, "a.json")
	b := filepath.Join(dir, "b.json")
	if err := writeStaffSession(a, testStaffSession()); err != nil {
		t.Fatal(err)
	}
	// b copies a's file: it names a's record, which is not b's.
	raw, _ := os.ReadFile(a)
	if err := os.WriteFile(b, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readStaffSession(b); err == nil || !strings.Contains(err.Error(), "another file") {
		t.Errorf("a copied file = %v, want a refusal", err)
	}
	if err := ks.Delete(staffSessionRecord(a)); err != nil {
		t.Fatal(err)
	}
	if _, err := readStaffSession(a); err == nil || !strings.Contains(err.Error(), "no longer in the keystore") {
		t.Errorf("a missing record = %v, want a refusal", err)
	}
}
