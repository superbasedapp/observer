package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/keystore"
)

// orgconsole_sessionstore_test.go: the org console session's cookie lives
// in the keystore, never in the session file (fork review ORG-S2); the file
// is read strictly (S-FMR2 "Deferred" 5); logout signs the session out at
// the org server (ORG-S2).

// orgConsoleTestKeystores holds one in-memory keystore per session-file
// directory, so no test of this package ever reaches the OS keychain or
// writes a secret file outside its temp directory.
var orgConsoleTestKeystores sync.Map

func init() {
	openOrgConsoleKeystore = func(path string) keystore.Store {
		s, _ := orgConsoleTestKeystores.LoadOrStore(filepath.Dir(path), &keystore.MemStore{})
		return s.(*keystore.MemStore)
	}
}

// useOrgConsoleKeystore points openOrgConsoleKeystore at s for the test.
// Tests that call it are not parallel: the seam is process-wide.
func useOrgConsoleKeystore(t *testing.T, s keystore.Store) {
	t.Helper()
	orig := openOrgConsoleKeystore
	t.Cleanup(func() { openOrgConsoleKeystore = orig })
	openOrgConsoleKeystore = func(string) keystore.Store { return s }
}

func TestOrgConsoleSessionSecretGoesToTheKeystore(t *testing.T) {
	for _, tc := range []struct {
		name  string
		store func(t *testing.T, dir string) keystore.Store
	}{
		{"memory keychain", func(*testing.T, string) keystore.Store { return &keystore.MemStore{} }},
		{"owner-only file store", func(t *testing.T, dir string) keystore.Store {
			if !keystore.FileFallbackSecure() {
				t.Skip("this platform build has no verified file store; the login fails closed there (TestOrgConsoleSessionFailsClosed)")
			}
			return keystore.NewFileStore(orgConsoleSessionKeystoreService, dir)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys := filepath.Join(t.TempDir(), "org-console-keys")
			useOrgConsoleKeystore(t, tc.store(t, keys))
			path := filepath.Join(t.TempDir(), "cfg", "org-console-session")
			in := orgConsoleSession{CookieName: "__Host-sbo_org_session", Value: "sess-secret", Origin: "https://org.example", Via: orgConsoleViaDevice}
			if err := writeOrgConsoleSessionStore(path, in); err != nil {
				t.Fatalf("write: %v", err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "sess-secret") {
				t.Fatalf("the session file holds the cookie: %q", raw)
			}
			if !strings.HasPrefix(string(raw), orgConsoleSessionHeader+"\n") {
				t.Fatalf("session file %q has no v2 header", raw)
			}
			if runtime.GOOS != "windows" {
				if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
					t.Fatalf("session file mode %v (%v), want 0600", st.Mode().Perm(), err)
				}
				if st, err := os.Stat(filepath.Dir(path)); err != nil || st.Mode().Perm() != 0o700 {
					t.Fatalf("session dir mode %v (%v), want 0700", st.Mode().Perm(), err)
				}
			}
			got, err := readOrgConsoleSession(path)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			if got.CookieName != in.CookieName || got.Value != in.Value || got.Origin != in.Origin || got.Via != in.Via || got.Record != orgConsoleSessionRecord(path) || got.Legacy {
				t.Fatalf("read back %+v", got)
			}
			if tc.name == "owner-only file store" {
				// The secret's file: sbo-org-console-session-v1.<record>, owner-only.
				secret := filepath.Join(keys, orgConsoleSessionKeystoreService+"."+orgConsoleSessionRecord(path))
				b, err := os.ReadFile(secret)
				if err != nil || string(b) != "sess-secret" {
					t.Fatalf("secret file %s: %q (%v)", secret, b, err)
				}
				if runtime.GOOS != "windows" {
					if st, _ := os.Stat(secret); st.Mode().Perm() != 0o600 {
						t.Fatalf("secret file mode %v, want 0600", st.Mode().Perm())
					}
				}
			}
			if err := removeOrgConsoleSession(path, got); err != nil {
				t.Fatalf("remove: %v", err)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the session file survived removal: %v", err)
			}
			if _, err := tc.store(t, keys).Get(got.Record); !errors.Is(err, keystore.ErrNotFound) {
				t.Fatalf("the keystore record survived removal: %v", err)
			}
		})
	}
}

// TestOrgConsoleSessionFailsClosed: with no safe keystore the login stores
// nothing, rather than write the cookie to a plain file.
func TestOrgConsoleSessionFailsClosed(t *testing.T) {
	useOrgConsoleKeystore(t, keystore.FailClosed())
	path := filepath.Join(t.TempDir(), "cfg", "org-console-session")
	err := writeOrgConsoleSessionStore(path, orgConsoleSession{CookieName: "sbo_org_session", Value: "sess-secret", Origin: "https://org.example"})
	if err == nil || !strings.Contains(err.Error(), "no safe place") {
		t.Fatalf("write with no keystore: %v, want a refusal", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a session file was written: %v", err)
	}

	// The login command refuses the same way.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sbo_org_session", Value: "sess-secret"})
		_, _ = w.Write([]byte(`{"user_id":"u-1"}`))
	}))
	t.Cleanup(srv.Close)
	root := newRootCmd()
	root.SetArgs([]string{"org-console", "login", "--server=" + srv.URL, "--session-file", path, "--email", "m@org.example", "--password-stdin"})
	root.SetIn(strings.NewReader("pw\n"))
	var errb strings.Builder
	root.SetOut(&strings.Builder{})
	root.SetErr(&errb)
	err = root.Execute()
	var ec exitErr
	if !errors.As(err, &ec) || int(ec) != dashExitFailed || !strings.Contains(errb.String(), "no safe place") {
		t.Fatalf("login with no keystore: %v %q, want exit %d", err, errb.String(), dashExitFailed)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a session file was written: %v", err)
	}
}

// TestOrgConsoleLegacySessionMoves: a session file an older CLI wrote (the
// cookie in it) works, and its first read moves the cookie to the keystore.
func TestOrgConsoleLegacySessionMoves(t *testing.T) {
	ks := &keystore.MemStore{}
	useOrgConsoleKeystore(t, ks)
	path := filepath.Join(t.TempDir(), "org-console-session")
	if err := os.WriteFile(path, []byte("sbo_org_session=old-secret\norigin=https://org.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		s, err := readOrgConsoleSession(path)
		if err != nil || s.CookieName != "sbo_org_session" || s.Value != "old-secret" || s.Origin != "https://org.example" {
			t.Fatalf("read %d: %+v (%v)", i, s, err)
		}
		raw, _ := os.ReadFile(path)
		if strings.Contains(string(raw), "old-secret") || !strings.HasPrefix(string(raw), orgConsoleSessionHeader) {
			t.Fatalf("read %d: the file still holds the cookie: %q", i, raw)
		}
	}
	if got, err := ks.Get(orgConsoleSessionRecord(path)); err != nil || got != "old-secret" {
		t.Fatalf("keystore %q (%v)", got, err)
	}

	// Where the keystore refuses, the old file still works this once and
	// keeps the cookie (nothing is lost).
	useOrgConsoleKeystore(t, keystore.FailClosed())
	old := filepath.Join(t.TempDir(), "org-console-session")
	if err := os.WriteFile(old, []byte("sbo_org_session=old-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := readOrgConsoleSession(old); err != nil || s.Value != "old-secret" {
		t.Fatalf("legacy read with no keystore: %+v (%v)", s, err)
	}
	if raw, _ := os.ReadFile(old); string(raw) != "sbo_org_session=old-secret\n" {
		t.Fatalf("the legacy file changed: %q", raw)
	}
}

// TestOrgConsoleSessionRecordIsTheFiles: a session file copied to another
// path does not carry the session with it, and a session whose secret is
// gone says to sign in again.
func TestOrgConsoleSessionRecordIsTheFiles(t *testing.T) {
	useOrgConsoleKeystore(t, &keystore.MemStore{})
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	if err := writeOrgConsoleSessionStore(a, orgConsoleSession{CookieName: "sbo_org_session", Value: "sess-a", Origin: "https://org.example"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(a)
	b := filepath.Join(dir, "b")
	if err := os.WriteFile(b, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOrgConsoleSession(b); err == nil || !strings.Contains(err.Error(), "another file's session") {
		t.Fatalf("a copied file: %v, want a refusal", err)
	}
	if err := openOrgConsoleKeystore(a).Delete(orgConsoleSessionRecord(a)); err != nil {
		t.Fatal(err)
	}
	if _, err := readOrgConsoleSession(a); err == nil || !strings.Contains(err.Error(), "no longer in the keystore") {
		t.Fatalf("a missing secret: %v, want a refusal", err)
	}
}

// orgConsoleLogoutServer is an org server stub for logout: it lists the
// signed-in session as current and ends it on DELETE.
type orgConsoleLogoutServer struct {
	*httptest.Server
	mu        sync.Mutex
	listCode  int // the session list's status (0: 200)
	delCode   int // the sign-out's status (0: 200)
	noCurrent bool
	ended     bool
	seen      []string
}

func newOrgConsoleLogoutServer(t *testing.T) *orgConsoleLogoutServer {
	t.Helper()
	s := &orgConsoleLogoutServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		c, err := r.Cookie("sbo_org_session")
		if err != nil || c.Value != "member-session" {
			http.Error(w, "no session", http.StatusUnauthorized)
			return
		}
		s.seen = append(s.seen, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/org/me/sessions":
			if s.listCode != 0 {
				w.WriteHeader(s.listCode)
				return
			}
			if s.ended {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			rows := []map[string]any{{"id": strings.Repeat("b", 64), "current": false}}
			if !s.noCurrent {
				rows = append(rows, map[string]any{"id": strings.Repeat("a", 64), "current": true})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"sessions": rows})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/org/me/sessions/"+strings.Repeat("a", 64):
			if s.delCode != 0 {
				w.WriteHeader(s.delCode)
				return
			}
			s.ended = true
			_, _ = w.Write([]byte(`{"revoked":true,"signed_out_current":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// TestOrgConsoleLogoutSignsOutAtTheServer: logout ends the session at the
// org server, not only here (ORG-S2); when the server cannot end it, the
// session is kept so logout can run again; --local-only forgets it here.
func TestOrgConsoleLogoutSignsOutAtTheServer(t *testing.T) {
	enrolled := ""
	origEnrolled := orgConsoleEnrolledURL
	t.Cleanup(func() { orgConsoleEnrolledURL = origEnrolled })
	orgConsoleEnrolledURL = func() string { return enrolled }
	t.Setenv("OBSERVER_ORG_URL", "")
	t.Setenv("OBSERVER_ORG_TOKEN", "")

	logout := func(path string, extra ...string) (int, string) {
		root := newRootCmd()
		root.SetArgs(append([]string{"org-console", "logout", "--session-file", path}, extra...))
		var errb strings.Builder
		root.SetOut(&strings.Builder{})
		root.SetErr(&errb)
		err := root.Execute()
		if err == nil {
			return 0, errb.String()
		}
		var ec exitErr
		if errors.As(err, &ec) {
			return int(ec), errb.String()
		}
		t.Fatalf("logout: %v", err)
		return -1, ""
	}
	store := func(t *testing.T, srv *orgConsoleLogoutServer, via string) string {
		t.Helper()
		origin, err := orgConsoleOrigin(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "org-console-session")
		if err := writeOrgConsoleSessionStore(path, orgConsoleSession{CookieName: "sbo_org_session", Value: "member-session", Origin: origin, Via: via}); err != nil {
			t.Fatal(err)
		}
		return path
	}
	gone := func(t *testing.T, path string) {
		t.Helper()
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the session file is still there: %v", err)
		}
		if _, err := openOrgConsoleKeystore(path).Get(orgConsoleSessionRecord(path)); !errors.Is(err, keystore.ErrNotFound) {
			t.Fatalf("the keystore record is still there: %v", err)
		}
	}
	kept := func(t *testing.T, path string) {
		t.Helper()
		if s, err := readOrgConsoleSession(path); err != nil || s.Value != "member-session" {
			t.Fatalf("the session was not kept: %+v (%v)", s, err)
		}
	}

	t.Run("signed out at the server, then forgotten", func(t *testing.T) {
		srv := newOrgConsoleLogoutServer(t)
		path := store(t, srv, orgConsoleViaPassword)
		code, msg := logout(path)
		if code != 0 || !strings.Contains(msg, "signed out at the org server") {
			t.Fatalf("exit %d: %s", code, msg)
		}
		if strings.Join(srv.seen, "|") != "GET /api/org/me/sessions|DELETE /api/org/me/sessions/"+strings.Repeat("a", 64) || !srv.ended {
			t.Fatalf("server saw %v (ended %v)", srv.seen, srv.ended)
		}
		gone(t, path)
		if code, msg := logout(path); code != 0 || !strings.Contains(msg, "no console session stored") {
			t.Fatalf("second logout: exit %d: %s", code, msg)
		}
	})
	t.Run("a pasted browser cookie: that browser is signed out too", func(t *testing.T) {
		srv := newOrgConsoleLogoutServer(t)
		path := store(t, srv, orgConsoleViaCookie)
		if code, msg := logout(path); code != 0 || !strings.Contains(msg, "browser") {
			t.Fatalf("exit %d: %s", code, msg)
		}
		gone(t, path)
	})
	t.Run("already ended at the server", func(t *testing.T) {
		srv := newOrgConsoleLogoutServer(t)
		srv.ended = true
		path := store(t, srv, orgConsoleViaPassword)
		if code, msg := logout(path); code != 0 || !strings.Contains(msg, "already ended") {
			t.Fatalf("exit %d: %s", code, msg)
		}
		gone(t, path)
	})
	t.Run("the server does not list it", func(t *testing.T) {
		srv := newOrgConsoleLogoutServer(t)
		srv.noCurrent = true
		path := store(t, srv, orgConsoleViaPassword)
		if code, msg := logout(path); code != 0 || !strings.Contains(msg, "lasts until it expires") {
			t.Fatalf("exit %d: %s", code, msg)
		}
		if len(srv.seen) != 1 {
			t.Fatalf("server saw %v, want only the list", srv.seen)
		}
		gone(t, path)
	})
	for _, f := range []struct {
		name          string
		list, signout int
	}{
		{"the list fails", http.StatusInternalServerError, 0},
		{"the sign-out fails", 0, http.StatusInternalServerError},
		{"the sign-out is refused", 0, http.StatusForbidden},
	} {
		t.Run(f.name+": the session is kept", func(t *testing.T) {
			srv := newOrgConsoleLogoutServer(t)
			srv.listCode, srv.delCode = f.list, f.signout
			path := store(t, srv, orgConsoleViaPassword)
			code, msg := logout(path)
			if code != dashExitUpstream || !strings.Contains(msg, "the session is kept") || !strings.Contains(msg, "--local-only") {
				t.Fatalf("exit %d: %s", code, msg)
			}
			kept(t, path)
			// --local-only forgets it here without asking the server.
			before := len(srv.seen)
			if code, msg := logout(path, "--local-only"); code != 0 {
				t.Fatalf("--local-only: exit %d: %s", code, msg)
			}
			if len(srv.seen) != before {
				t.Fatalf("--local-only reached the server: %v", srv.seen[before:])
			}
			gone(t, path)
		})
	}
	t.Run("an unreachable server keeps the session", func(t *testing.T) {
		srv := newOrgConsoleLogoutServer(t)
		path := store(t, srv, orgConsoleViaPassword)
		srv.Close()
		if code, msg := logout(path); code != dashExitUpstream || !strings.Contains(msg, "the session is kept") {
			t.Fatalf("exit %d: %s", code, msg)
		}
		kept(t, path)
	})
	t.Run("never sent to another server", func(t *testing.T) {
		srv := newOrgConsoleLogoutServer(t)
		other := newOrgConsoleLogoutServer(t)
		path := store(t, srv, orgConsoleViaPassword)
		if code, msg := logout(path, "--server="+other.URL); code != dashExitUsage || !strings.Contains(msg, "refusing to send") {
			t.Fatalf("exit %d: %s", code, msg)
		}
		if len(srv.seen)+len(other.seen) != 0 {
			t.Fatalf("requests sent: %v %v", srv.seen, other.seen)
		}
		kept(t, path)
	})
	t.Run("an unreadable file is forgotten here", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "org-console-session")
		if err := os.WriteFile(path, []byte(orgConsoleSessionHeader+"\ncookie=sbo_org_session\nrecord="+orgConsoleSessionRecord(path)+"\nevil=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, msg := logout(path); code != 0 || !strings.Contains(msg, "forgotten here") {
			t.Fatalf("exit %d: %s", code, msg)
		}
		gone(t, path)
	})
}
