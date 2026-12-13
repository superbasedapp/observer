package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/keystore"
)

// orgconsole_sessionstore.go keeps the org console session's cookie out of
// the session file (fork review ORG-S2 and MSC-1): the cookie value goes to
// the platform keystore (internal/keystore), and the file keeps only what is
// not a secret: the cookie's name, the keystore record's name, the origin
// the session was signed in at and how it was obtained.
//
// The keystore is the OS keychain on macOS and Windows (OS-backed
// encryption), and on Linux by default the hardened owner-only file store
// (0600 files in a 0700 directory it verifies is the user's own and not a
// symlink, written atomically; OBSERVER_OS_KEYCHAIN=1 uses the Secret
// Service). Where neither is available the login refuses rather than write
// the cookie to a plain file. In the file store the secret's file is
// <dir of the session file>/org-console-keys/sbo-org-console-session-v1.<record>.
//
// The file is read strictly (S-FMR2 "Deferred" 5): each line once, no line
// the CLI did not write. Before, the last origin= line won, so one appended
// line rebound the session to another server.
//
// A session file written before this change (the cookie in it) is moved to
// the keystore on its next read; if that fails it still works that once.

// orgConsoleSessionKeystoreService is the keystore service of the org
// console session's cookie (listed in internal/keystore's services table,
// so `observer uninstall --all` removes it).
const orgConsoleSessionKeystoreService = "sbo-org-console-session-v1"

// orgConsoleSessionHeader is a session file's first line since v1.49.2.
const orgConsoleSessionHeader = "sbo-org-console-session v2"

// How a stored session was obtained (the file's via= line). cookie is a
// pasted browser cookie stored as given (an org server older than the
// exchange): the browser's own session. cookie-cli is a pasted cookie the
// org server swapped for a session of the CLI's own, or one that already
// was (review R2-S3).
const (
	orgConsoleViaPassword  = "password"
	orgConsoleViaDevice    = "device"
	orgConsoleViaCookie    = "cookie"
	orgConsoleViaCookieCLI = "cookie-cli"
)

// orgConsoleSession is a stored console session.
type orgConsoleSession struct {
	CookieName string
	// Value is the cookie's value: the secret.
	Value string
	// Origin is the org server the session was signed in at ("" in a file
	// an older CLI wrote, which records none).
	Origin string
	// Record is the keystore record holding Value ("" in a legacy file).
	Record string
	// Via is how the session was obtained ("" in a legacy file).
	Via string
	// Legacy marks a file that holds the cookie itself.
	Legacy bool
}

// Cookie is the session as the request cookie the CLI sends back.
func (s orgConsoleSession) Cookie() *http.Cookie {
	return &http.Cookie{Name: s.CookieName, Value: s.Value} //nolint:gosec // G124: a request cookie the CLI sends back; Secure, HttpOnly and SameSite are Set-Cookie attributes
}

// orgConsoleKeysDir is the keystore file store's directory for the session
// file at path. The guard's R-116 protects it (internal/policy
// rules_orgconsole.go: **/org-console-keys/** and the record name
// **/sbo-org-console-session-v1.*); TestOrgConsoleKeystoreFilesAreGuarded
// pins that every file written there is read-denied.
func orgConsoleKeysDir(path string) string {
	return filepath.Join(filepath.Dir(path), "org-console-keys")
}

// openOrgConsoleKeystore returns the keystore for the session file at path:
// its file store lives in a directory beside the file. A package var so
// tests choose the backend.
var openOrgConsoleKeystore = func(path string) keystore.Store {
	return keystore.Open(orgConsoleSessionKeystoreService, orgConsoleKeysDir(path), nil)
}

// orgConsoleSessionRecord is the keystore record of the session file at
// path: one record per file, so two --session-file sessions never share one.
func orgConsoleSessionRecord(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	sum := sha256.Sum256([]byte(abs))
	return "session-" + hex.EncodeToString(sum[:8])
}

// formatOrgConsoleSession is a session file's content: no secret, each
// line once.
func formatOrgConsoleSession(s orgConsoleSession) string {
	var b strings.Builder
	b.WriteString(orgConsoleSessionHeader + "\n")
	b.WriteString("cookie=" + s.CookieName + "\n")
	b.WriteString("record=" + s.Record + "\n")
	if s.Origin != "" {
		b.WriteString("origin=" + s.Origin + "\n")
	}
	if s.Via != "" {
		b.WriteString("via=" + s.Via + "\n")
	}
	return b.String()
}

// orgConsoleSessionKeys are the lines a v2 file may hold.
var orgConsoleSessionKeys = map[string]bool{"cookie": true, "record": true, "origin": true, "via": true}

// parseOrgConsoleSession reads a session file strictly: a v2 file (the
// header, then each known line at most once, the cookie name and the record
// required), or a legacy one (the cookie name=value, then at most one
// origin= line). Any other line, or a line twice, refuses the file: a
// session is never read past a line someone appended.
func parseOrgConsoleSession(b []byte) (orgConsoleSession, error) {
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		return orgConsoleSession{}, errors.New("it is empty")
	}
	if lines[0] == orgConsoleSessionHeader {
		vals := map[string]string{}
		for _, l := range lines[1:] {
			k, v, ok := strings.Cut(l, "=")
			if !ok || !orgConsoleSessionKeys[k] {
				return orgConsoleSession{}, fmt.Errorf("it has a line the CLI does not write (%q)", orgConsoleSafeLinePrefix(l))
			}
			if _, dup := vals[k]; dup {
				return orgConsoleSession{}, fmt.Errorf("it has two %s= lines", k)
			}
			vals[k] = v
		}
		s := orgConsoleSession{CookieName: vals["cookie"], Record: vals["record"], Origin: vals["origin"], Via: vals["via"]}
		if s.CookieName == "" || s.Record == "" {
			return orgConsoleSession{}, errors.New("it names no cookie or no keystore record")
		}
		return s, nil
	}
	name, value, found := strings.Cut(lines[0], "=")
	if !found || name == "" || value == "" {
		return orgConsoleSession{}, errors.New("it is not name=value")
	}
	s := orgConsoleSession{CookieName: name, Value: value, Legacy: true}
	seenOrigin := false
	for _, l := range lines[1:] {
		o, has := strings.CutPrefix(l, "origin=")
		if !has {
			return orgConsoleSession{}, fmt.Errorf("it has a line the CLI does not write (%q)", orgConsoleSafeLinePrefix(l))
		}
		if seenOrigin {
			return orgConsoleSession{}, errors.New("it has two origin= lines")
		}
		seenOrigin, s.Origin = true, o
	}
	return s, nil
}

// orgConsoleSafeLinePrefix is the start of a refused line for the error
// text: up to its first "=", never a value that might be a secret.
func orgConsoleSafeLinePrefix(l string) string {
	k, _, _ := strings.Cut(l, "=")
	if len(k) > 24 {
		k = k[:24]
	}
	return k + "="
}

// writeOrgConsoleSessionStore stores s's cookie in the keystore and the
// rest in path (0600, in a 0700 directory, atomically). It refuses when the
// keystore has no safe backend, and leaves no secret in the file.
func writeOrgConsoleSessionStore(path string, s orgConsoleSession) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	ks := openOrgConsoleKeystore(path)
	rec := orgConsoleSessionRecord(path)
	if err := ks.Set(rec, s.Value); err != nil {
		if errors.Is(err, keystore.ErrInsecureFallbackUnavailable) {
			return errors.New("this computer has no safe place for the console session (no OS keychain, and no owner-only file store on this platform); nothing was stored")
		}
		return fmt.Errorf("store the console session in the %s keystore: %w", ks.Backend(), err)
	}
	s.Record = rec
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(formatOrgConsoleSession(s)), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readOrgConsoleSession loads the session file at path and its cookie from
// the keystore. A legacy file is moved to the keystore and rewritten; if
// that fails, its cookie still works this once.
func readOrgConsoleSession(path string) (orgConsoleSession, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the member's own session file
	if err != nil {
		return orgConsoleSession{}, err
	}
	s, err := parseOrgConsoleSession(b)
	if err != nil {
		return orgConsoleSession{}, fmt.Errorf("session file %s is not one the CLI wrote: %w; sign in again with `observer org-console login`", path, err)
	}
	if s.Legacy {
		_ = writeOrgConsoleSessionStore(path, s)
		return s, nil
	}
	if s.Record != orgConsoleSessionRecord(path) {
		return orgConsoleSession{}, fmt.Errorf("session file %s names another file's session; sign in again with `observer org-console login`", path)
	}
	v, err := openOrgConsoleKeystore(path).Get(s.Record)
	if errors.Is(err, keystore.ErrNotFound) {
		return orgConsoleSession{}, fmt.Errorf("the console session of %s is no longer in the keystore; sign in again with `observer org-console login`", path)
	}
	if err != nil {
		return orgConsoleSession{}, fmt.Errorf("read the console session from the keystore: %w", err)
	}
	if v == "" {
		return orgConsoleSession{}, fmt.Errorf("the console session of %s in the keystore is empty; sign in again with `observer org-console login`", path)
	}
	s.Value = v
	return s, nil
}

// removeOrgConsoleSession deletes the session's keystore record and its
// file.
func removeOrgConsoleSession(path string, s orgConsoleSession) error {
	if s.Record != "" {
		if err := openOrgConsoleKeystore(path).Delete(s.Record); err != nil && !errors.Is(err, keystore.ErrNotFound) {
			return fmt.Errorf("remove the console session from the keystore: %w", err)
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
