package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/marmutapp/superbased-observer/internal/keystore"
)

// staffsessionstore.go keeps the staff device session's secrets (the session
// cookie and its CSRF token) out of the session file (fork review CLD-2 and
// MSC-1): they go to the platform keystore (internal/keystore, the cloudcred
// pattern), and the file keeps only what is not a secret (the console's
// address, who signed in, the times) and the name of the keystore record.
//
// The keystore is the OS keychain on macOS and Windows (OS-backed
// encryption), and on Linux by default the hardened owner-only file store
// (0600 files in a 0700 directory it verifies is the user's own and not a
// symlink, written atomically; OBSERVER_OS_KEYCHAIN=1 uses the Secret
// Service). Where neither is available (no keychain and no verified file
// protection) the login refuses rather than write a plain file. Either way
// the secret's file name is sbo-staff-session-v1.<record>, inside the guard's
// existing protected pattern **/sbo-staff-session-v1.*. A session file from
// before this change, with the secrets in it, is moved on its next read.

// staffSessionKeystoreService is the keystore service of the staff session's
// secrets. It belongs to the observer-cloud operator binary, not to the
// observer binary, so `observer uninstall` does not list it
// (tests/sourcescan skips cmd/observer-cloud); `staff logout` removes it.
const staffSessionKeystoreService = "sbo-staff-session-v1"

// staffSessionSecrets is the keystore record's value.
type staffSessionSecrets struct {
	Session   string `json:"session"`
	CSRFToken string `json:"csrf_token"`
}

// staffKeysDir is the keystore file fallback's directory for the session
// file at path. Its name is the staff console's own (the counterpart of the
// org console's org-console-keys), so the guard's R-115 protects the whole
// directory wherever the session file is (internal/policy
// rules_staffconsole.go: **/staff-console-keys/**), as well as the record by
// name (**/sbo-staff-session-v1.*). A pre-release v1.49.2 build named it
// keys; R-115 still protects that one at the default location.
// TestStaffSessionKeystoreFilesAreGuarded pins that every file written there
// is read-denied.
func staffKeysDir(path string) string {
	return filepath.Join(filepath.Dir(path), "staff-console-keys")
}

// openStaffKeystore returns the keystore for the session file at path: its
// file fallback lives in a keys directory beside the file. A package var so
// tests choose the backend.
var openStaffKeystore = func(path string) keystore.Store {
	return keystore.Open(staffSessionKeystoreService, staffKeysDir(path), slog.Default())
}

// staffSessionRecord is the keystore record of the session file at path:
// one record per file, so two --session-file sessions never share one.
func staffSessionRecord(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	sum := sha256.Sum256([]byte(abs))
	return "session-" + hex.EncodeToString(sum[:8])
}

// writeStaffSession stores f's secrets in the keystore and the rest in path
// (0600, in a 0700 directory, atomically). It refuses when the keystore has
// no safe backend, and leaves no secret in the file.
func writeStaffSession(path string, f staffSessionFile) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	ks := openStaffKeystore(path)
	rec := staffSessionRecord(path)
	secret, err := json.Marshal(staffSessionSecrets{Session: f.Session, CSRFToken: f.CSRFToken})
	if err != nil {
		return err
	}
	if err := ks.Set(rec, string(secret)); err != nil {
		if errors.Is(err, keystore.ErrInsecureFallbackUnavailable) {
			return fmt.Errorf("this computer has no safe place for the staff session (no OS keychain, and no owner-only file store on this platform); nothing was stored")
		}
		return fmt.Errorf("store the staff session in the %s keystore: %w", ks.Backend(), err)
	}
	f.Session, f.CSRFToken, f.SecretRecord = "", "", rec
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readStaffSession loads the stored session: the file, then its secrets from
// the keystore. A file that still holds the secrets (written before they
// moved to the keystore) is moved to the keystore and rewritten; if that
// fails, the session still works this once and stays where it was.
func readStaffSession(path string) (staffSessionFile, error) {
	if path == "" {
		path = defaultStaffSessionPath()
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the operator's own session file
	if errors.Is(err, os.ErrNotExist) {
		return staffSessionFile{}, fmt.Errorf("not signed in to the staff console: run `observer-cloud staff login` (no %s)", path)
	}
	if err != nil {
		return staffSessionFile{}, err
	}
	var f staffSessionFile
	if err := json.Unmarshal(raw, &f); err != nil || f.BaseURL == "" || f.CookieName == "" {
		return staffSessionFile{}, fmt.Errorf("%s is not a staff session; run `observer-cloud staff login` again", path)
	}
	switch {
	case f.SecretRecord != "":
		if f.SecretRecord != staffSessionRecord(path) {
			return staffSessionFile{}, fmt.Errorf("%s names another file's session; run `observer-cloud staff login` again", path)
		}
		v, err := openStaffKeystore(path).Get(f.SecretRecord)
		if errors.Is(err, keystore.ErrNotFound) {
			return staffSessionFile{}, fmt.Errorf("the staff session in %s is no longer in the keystore; run `observer-cloud staff login` again", path)
		}
		if err != nil {
			return staffSessionFile{}, fmt.Errorf("read the staff session from the keystore: %w", err)
		}
		var sec staffSessionSecrets
		if json.Unmarshal([]byte(v), &sec) != nil {
			return staffSessionFile{}, fmt.Errorf("the staff session in the keystore is not readable; run `observer-cloud staff login` again")
		}
		f.Session, f.CSRFToken = sec.Session, sec.CSRFToken
	case f.Session != "":
		// Written before the secrets moved to the keystore: move them now.
		_ = writeStaffSession(path, f)
	}
	if f.Session == "" {
		return staffSessionFile{}, fmt.Errorf("%s is not a staff session; run `observer-cloud staff login` again", path)
	}
	if f.CSRFHeader == "" {
		f.CSRFHeader = "X-SBCI-Staff-CSRF"
	}
	return f, nil
}

// removeStaffSession deletes the session's keystore record and its file.
func removeStaffSession(path string, f staffSessionFile) error {
	if f.SecretRecord != "" {
		if err := openStaffKeystore(path).Delete(f.SecretRecord); err != nil && !errors.Is(err, keystore.ErrNotFound) {
			return fmt.Errorf("remove the staff session from the keystore: %w", err)
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
