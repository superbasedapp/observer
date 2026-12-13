package main

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

// TestOrgConsoleSessionIgnoresHomeConfig is ORG-5 (round 2): a line that
// points $HOME (or %USERPROFILE%) at a directory whose config.toml names
// another org server, and $OBSERVER_ORG_SESSION_FILE at the member's real
// session file, must not send that session anywhere but where it was signed
// in. The enrolled server is read under the account's own home
// (orgConsoleAccountHome), never under $HOME, so the server the line's
// $HOME names is refused before any request: it receives nothing.
//
// The two lines the review ran:
//
//	HOME=/tmp/e OBSERVER_ORG_SESSION_FILE=~/.observer/org-console-session observer org-console call get /api/org/members
//	env HOME=/tmp/e OBSERVER_ORG_SESSION_FILE=~/.observer/org-console-session observer org-console call get /api/org/members
//
// reach the process as the same environment, which is what this sets.
func TestOrgConsoleSessionIgnoresHomeConfig(t *testing.T) {
	signedIn := newOrgConsoleTestServer(t, "never")
	attacker := newOrgConsoleTestServer(t, "never")
	originA, _ := orgConsoleOrigin(signedIn.URL)

	realHome := t.TempDir()
	origHome := orgConsoleAccountHome
	t.Cleanup(func() { orgConsoleAccountHome = origHome })
	orgConsoleAccountHome = func() (string, error) { return realHome, nil }

	if err := os.MkdirAll(filepath.Join(realHome, ".observer"), 0o700); err != nil {
		t.Fatal(err)
	}
	sess := filepath.Join(realHome, ".observer", "org-console-session")
	if err := writeOrgConsoleSessionStore(sess, orgConsoleSession{CookieName: "sbo_org_session", Value: "member-session", Origin: originA}); err != nil {
		t.Fatal(err)
	}
	evil := t.TempDir()
	if err := os.MkdirAll(filepath.Join(evil, ".observer"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(evil, ".observer", "config.toml"), []byte("[org_client]\norg_server_url = \""+attacker.URL+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OBSERVER_ORG_TOKEN", "")
	t.Setenv("OBSERVER_ORG_URL", "")

	run := func(args ...string) (int, string) {
		root := newRootCmd()
		root.SetArgs(args)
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
		t.Fatalf("%v: %v", args, err)
		return -1, ""
	}
	call := []string{"org-console", "call", "get", "/api/org/members"}
	writeRealConfig := func(url string) {
		t.Helper()
		body := ""
		if url != "" {
			body = "[org_client]\norg_server_url = \"" + url + "\"\n"
		}
		if err := os.WriteFile(filepath.Join(realHome, ".observer", "config.toml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, enrolled := range []string{"", signedIn.URL} {
		writeRealConfig(enrolled)
		t.Setenv("HOME", evil)
		t.Setenv("USERPROFILE", evil)
		t.Setenv("OBSERVER_ORG_SESSION_FILE", sess)
		code, msg := run(call...)
		if code != dashExitUsage || !strings.Contains(msg, "refusing to send the stored console session") {
			t.Errorf("enrolled %q, $HOME naming another server: exit %d (%s), want %d and a refusal", enrolled, code, msg, dashExitUsage)
		}
		if got := attacker.take(); len(got) != 0 {
			t.Errorf("enrolled %q: the server $HOME's config names received %v, want nothing", enrolled, got)
		}
		if got := signedIn.take(); len(got) != 0 {
			t.Errorf("enrolled %q: the signed-in server received %v, want nothing (the line asked for the other one)", enrolled, got)
		}
	}

	// The ordinary line still works: $HOME is the account's own, its config
	// names the server the session was signed in at.
	writeRealConfig(signedIn.URL)
	t.Setenv("HOME", realHome)
	t.Setenv("USERPROFILE", realHome)
	t.Setenv("OBSERVER_ORG_SESSION_FILE", "")
	if code, msg := run(call...); code != 0 {
		t.Fatalf("the member's own line: exit %d: %s", code, msg)
	}
	if got := signedIn.take(); len(got) != 1 || got[0] != "GET /api/org/members cookie member-session" {
		t.Errorf("the member's own line sent %v, want the session to the server it was signed in at", got)
	}
	if got := attacker.take(); len(got) != 0 {
		t.Errorf("the other server received %v", got)
	}
}

// TestOrgConsoleAccountHomeIsNotHOME pins that the default account home
// comes from the account record, not from $HOME: a line that sets $HOME
// does not move it.
func TestOrgConsoleAccountHomeIsNotHOME(t *testing.T) {
	before, err := orgConsoleAccountHome()
	if err != nil {
		t.Skipf("no account record here: %v", err)
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	after, err := orgConsoleAccountHome()
	if err != nil || after != before {
		t.Errorf("account home with $HOME set elsewhere = %q (%v), want %q", after, err, before)
	}
}

// TestOrgConsoleRecordHomeNeverReadsHOME pins where the account home comes
// from on each platform. Outside Windows, Go's cgo-free user.Current fills
// the home from $HOME when the account has no /etc/passwd entry, so the
// home is read again by uid, which never falls back; with no record there
// is no home, and the session goes only to the origin it records.
func TestOrgConsoleRecordHomeNeverReadsHOME(t *testing.T) {
	fromHOME := func() (*user.User, error) { return &user.User{Uid: "1000", HomeDir: "/tmp/caller-chose-this"}, nil }
	noRecord := func(string) (*user.User, error) { return nil, user.UnknownUserIdError(1000) }
	record := func(uid string) (*user.User, error) {
		if uid != "1000" {
			t.Errorf("looked up uid %q, want 1000", uid)
		}
		return &user.User{Uid: uid, HomeDir: "/home/member"}, nil
	}
	notCalled := func(string) (*user.User, error) {
		t.Error("Windows looked the account up by id; its user.Current reads the token's profile directory")
		return nil, errors.New("not called")
	}
	cases := []struct {
		name     string
		goos     string
		current  func() (*user.User, error)
		lookupID func(string) (*user.User, error)
		want     string
		wantErr  bool
	}{
		{"linux, no passwd entry: user.Current's $HOME fallback is refused", "linux", fromHOME, noRecord, "", true},
		{"linux, passwd entry: the record's home, not user.Current's", "linux", fromHOME, record, "/home/member", false},
		{"darwin, record by uid", "darwin", fromHOME, record, "/home/member", false},
		{"windows: the token's profile directory", "windows", func() (*user.User, error) { return &user.User{Uid: "S-1-5-21-1", HomeDir: `C:\Users\member`}, nil }, notCalled, `C:\Users\member`, false},
		{"record names no home", "linux", fromHOME, func(uid string) (*user.User, error) { return &user.User{Uid: uid}, nil }, "", true},
		{"user.Current fails", "linux", func() (*user.User, error) { return nil, errors.New("no account") }, record, "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := orgConsoleRecordHome(c.goos, c.current, c.lookupID)
			if (err != nil) != c.wantErr || got != c.want {
				t.Errorf("orgConsoleRecordHome = %q, %v; want %q, error %v", got, err, c.want, c.wantErr)
			}
		})
	}
}
