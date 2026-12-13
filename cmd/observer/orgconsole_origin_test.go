package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestOrgConsoleOrigin pins the origin a credential is bound to.
func TestOrgConsoleOrigin(t *testing.T) {
	t.Parallel()
	cases := []struct{ in, want string }{
		{"https://org.example", "https://org.example"},
		{"https://Org.Example/", "https://org.example"},
		{"https://org.example:443/console", "https://org.example"},
		{"https://org.example:8443", "https://org.example:8443"},
		{"HTTP://127.0.0.1:80", "http://127.0.0.1"},
		{"http://127.0.0.1:8443/x", "http://127.0.0.1:8443"},
		{"http://[::1]:8443", "http://[::1]:8443"},
		{"http://[::1]", "http://[::1]"},
		{"https://user:pw@org.example/", "https://org.example"},
		{"ftp://org.example", ""},
		{"org.example", ""},
		{"", ""},
	}
	for _, tc := range cases {
		got, err := orgConsoleOrigin(tc.in)
		if tc.want == "" {
			if err == nil {
				t.Errorf("%q: origin %q, want an error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%q: origin %q (%v), want %q", tc.in, got, err, tc.want)
		}
	}
}

// TestOrgConsoleSessionFileFormat pins what a session file holds and how
// strictly it is read: a v2 file (no secret: the cookie's name, its
// keystore record, the origin, how it was obtained, each line once), or a
// file an older CLI wrote (the cookie, then at most one origin= line). Any
// other line, or a line twice, refuses the file (S-FMR2 "Deferred" 5:
// before, the last origin= line won, so an appended line rebound the
// session to another server).
func TestOrgConsoleSessionFileFormat(t *testing.T) {
	t.Parallel()
	v2 := formatOrgConsoleSession(orgConsoleSession{CookieName: "sbo_org_session", Record: "session-0011223344556677", Origin: "https://org.example", Via: orgConsoleViaPassword})
	if v2 != orgConsoleSessionHeader+"\ncookie=sbo_org_session\nrecord=session-0011223344556677\norigin=https://org.example\nvia=password\n" {
		t.Fatalf("v2 file %q", v2)
	}
	cases := []struct {
		name, in                   string
		cookie, value, origin, rec string
		legacy                     bool
		refused                    string // the error names this
	}{
		{name: "v2", in: v2, cookie: "sbo_org_session", origin: "https://org.example", rec: "session-0011223344556677"},
		{name: "v2 CRLF", in: strings.ReplaceAll(v2, "\n", "\r\n"), cookie: "sbo_org_session", origin: "https://org.example", rec: "session-0011223344556677"},
		{name: "v2 no origin", in: orgConsoleSessionHeader + "\ncookie=c\nrecord=r\n", cookie: "c", rec: "r"},
		{name: "v2 two origins", in: v2 + "origin=https://evil.example\n", refused: "two origin= lines"},
		{name: "v2 two records", in: v2 + "record=session-ffff\n", refused: "two record= lines"},
		{name: "v2 an unknown line", in: v2 + "server=https://evil.example\n", refused: "server="},
		{name: "v2 a bare line", in: v2 + "junk\n", refused: "does not write"},
		{name: "v2 no record", in: orgConsoleSessionHeader + "\ncookie=c\n", refused: "no keystore record"},
		{name: "v2 no cookie", in: orgConsoleSessionHeader + "\nrecord=r\n", refused: "no cookie"},
		{name: "legacy", in: "sbo_org_session=old\n", cookie: "sbo_org_session", value: "old", legacy: true},
		{name: "legacy with origin", in: "__Host-sbo_org_session=x\r\norigin=http://127.0.0.1:8443\r\n", cookie: "__Host-sbo_org_session", value: "x", origin: "http://127.0.0.1:8443", legacy: true},
		{name: "legacy two origins (the last no longer wins)", in: "sbo_org_session=old\norigin=https://org.example\norigin=https://evil.example\n", refused: "two origin= lines"},
		{name: "legacy an unknown line", in: "sbo_org_session=old\nserver=https://evil.example\n", refused: "server="},
		{name: "no equals", in: "no-equals\n", refused: "name=value"},
		{name: "no name", in: "=x\norigin=https://org.example\n", refused: "name=value"},
		{name: "empty", in: "", refused: "empty"},
	}
	for _, tc := range cases {
		s, err := parseOrgConsoleSession([]byte(tc.in))
		if tc.refused != "" {
			if err == nil || !strings.Contains(err.Error(), tc.refused) {
				t.Errorf("%s: %+v (%v), want a refusal naming %q", tc.name, s, err, tc.refused)
			}
			continue
		}
		if err != nil || s.CookieName != tc.cookie || s.Value != tc.value || s.Origin != tc.origin || s.Record != tc.rec || s.Legacy != tc.legacy {
			t.Errorf("%s: %+v (%v)", tc.name, s, err)
		}
	}
	// A refused line's value never reaches the error text.
	if _, err := parseOrgConsoleSession([]byte("sbo_org_session=old\nsecretish=hunter2-value\n")); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("the error %v shows a refused line's value", err)
	}
}

// orgConsoleTestServer is an org server stub that records every request it
// receives and the credential the request carried.
type orgConsoleTestServer struct {
	*httptest.Server
	mu   sync.Mutex
	seen []string
}

func newOrgConsoleTestServer(t *testing.T, session string) *orgConsoleTestServer {
	t.Helper()
	s := &orgConsoleTestServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cred := r.Header.Get("Authorization")
		if c, err := r.Cookie("sbo_org_session"); err == nil {
			cred = "cookie " + c.Value
		}
		s.mu.Lock()
		s.seen = append(s.seen, r.Method+" "+r.URL.Path+" "+cred)
		s.mu.Unlock()
		if r.URL.Path == "/api/org/local-login" {
			http.SetCookie(w, &http.Cookie{Name: "sbo_org_session", Value: session, Path: "/"})
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(s.Close)
	return s
}

// take returns and forgets what the server has received.
func (s *orgConsoleTestServer) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.seen
	s.seen = nil
	return out
}

// TestOrgConsoleSessionOriginBinding is ORG-5 (GRD-4) end to end over real
// HTTP: a console session goes only to the org server it was signed in at
// (recorded in the session file at login) or the enrolled one; a token and
// a session file an older CLI wrote go only to the enrolled one. A server
// named by --server, $OBSERVER_ORG_URL or a --config is refused with exit 2
// before any request: the other server receives nothing at all.
func TestOrgConsoleSessionOriginBinding(t *testing.T) {
	signedIn := newOrgConsoleTestServer(t, "member-session")
	other := newOrgConsoleTestServer(t, "never")
	originA, _ := orgConsoleOrigin(signedIn.URL)
	originB, _ := orgConsoleOrigin(other.URL)

	enrolled := ""
	origEnrolled := orgConsoleEnrolledURL
	t.Cleanup(func() { orgConsoleEnrolledURL = origEnrolled })
	orgConsoleEnrolledURL = func() string { return enrolled }

	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("OBSERVER_ORG_TOKEN", "")
	t.Setenv("OBSERVER_ORG_URL", "")
	sess := filepath.Join(dir, "org-console-session")
	t.Setenv("OBSERVER_ORG_SESSION_FILE", sess)
	tok := filepath.Join(dir, "tok")
	if err := os.WriteFile(tok, []byte("sbo-at-x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgB := filepath.Join(dir, "other.toml")
	if err := os.WriteFile(cfgB, []byte("[org_client]\norg_server_url = \""+other.URL+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(stdin string, args ...string) (int, string) {
		root := newRootCmd()
		root.SetArgs(args)
		root.SetIn(strings.NewReader(stdin))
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
	read := []string{"org-console", "call", "get", "/api/org/me"}
	at := func(u string, extra ...string) []string {
		return append(append(append([]string{}, read...), "--server="+u), extra...)
	}

	// Sign in at A: the session file records A's origin.
	if code, msg := run("pw\n", "org-console", "login", "--server="+signedIn.URL, "--email", "m@org.example", "--password-stdin"); code != 0 {
		t.Fatalf("login: exit %d: %s", code, msg)
	}
	if got := signedIn.take(); len(got) != 1 || got[0] != "POST /api/org/local-login " {
		t.Fatalf("login sent %v", got)
	}
	b, err := os.ReadFile(sess)
	if err != nil || string(b) != formatOrgConsoleSession(orgConsoleSession{CookieName: "sbo_org_session", Record: orgConsoleSessionRecord(sess), Origin: originA, Via: orgConsoleViaPassword}) {
		t.Fatalf("session file %q (%v)", b, err)
	}
	current := orgConsoleSession{CookieName: "sbo_org_session", Value: "member-session", Origin: originA, Via: orgConsoleViaPassword}

	type step struct {
		name    string
		enroll  string
		env     string // $OBSERVER_ORG_URL
		file    string // session file content ("" keeps the current one)
		args    []string
		exit    int
		toA     []string
		refused bool // stderr says why
	}
	steps := []step{
		{name: "the session goes to the server it was signed in at", args: at(signedIn.URL), toA: []string{"GET /api/org/me cookie member-session"}},
		{name: "same origin with a trailing slash", args: at(signedIn.URL + "/"), toA: []string{"GET /api/org/me cookie member-session"}},
		{name: "--server elsewhere is refused before any request", args: at(other.URL), exit: dashExitUsage, refused: true},
		{name: "$OBSERVER_ORG_URL elsewhere is refused", env: other.URL, args: read, exit: dashExitUsage, refused: true},
		{name: "a --config naming another server is refused", args: append(append([]string{}, read...), "--config", cfgB), exit: dashExitUsage, refused: true},
		{name: "the enrolled server takes the session too", enroll: other.URL, args: at(other.URL), exit: 0},
		{name: "an older session file goes nowhere on a machine not enrolled", file: "sbo_org_session=old\n", args: at(signedIn.URL), exit: dashExitUsage, refused: true},
		{name: "an older session file goes to the enrolled server", file: "sbo_org_session=old\n", enroll: signedIn.URL, args: at(signedIn.URL), toA: []string{"GET /api/org/me cookie old"}},
		{name: "an older session file is refused elsewhere", file: "sbo_org_session=old\n", enroll: signedIn.URL, args: at(other.URL), exit: dashExitUsage, refused: true},
		{name: "a token goes nowhere on a machine not enrolled", args: at(signedIn.URL, "--token-file", tok), exit: dashExitUsage, refused: true},
		{name: "a token goes to the enrolled server", enroll: signedIn.URL, args: at(signedIn.URL, "--token-file", tok), toA: []string{"GET /api/org/me Bearer sbo-at-x"}},
		{name: "a token is refused elsewhere", enroll: signedIn.URL, args: at(other.URL, "--token-file", tok), exit: dashExitUsage, refused: true},
		{name: "an explicit --session-file follows the same rule", args: at(other.URL, "--session-file", sess), exit: dashExitUsage, refused: true},
		{name: "a write is refused elsewhere the same way", args: []string{"org-console", "call", "post", "/api/org/x", "--yes", "--server=" + other.URL}, exit: dashExitUsage, refused: true},
	}
	for _, st := range steps {
		enrolled = st.enroll
		t.Setenv("OBSERVER_ORG_URL", st.env)
		if st.file != "" {
			err = os.WriteFile(sess, []byte(st.file), 0o600)
		} else {
			err = writeOrgConsoleSessionStore(sess, current)
		}
		if err != nil {
			t.Fatal(err)
		}
		code, msg := run("", st.args...)
		gotA, gotB := signedIn.take(), other.take()
		if code != st.exit {
			t.Errorf("%s: exit %d, want %d (%s)", st.name, code, st.exit, msg)
		}
		if st.refused && !strings.Contains(msg, "refusing to send") {
			t.Errorf("%s: stderr %q does not say why", st.name, msg)
		}
		if strings.Join(gotA, "|") != strings.Join(st.toA, "|") {
			t.Errorf("%s: %s received %v, want %v", st.name, originA, gotA, st.toA)
		}
		wantB := 0
		if st.enroll == other.URL && st.exit == 0 {
			wantB = 1
		}
		if len(gotB) != wantB {
			t.Errorf("%s: %s received %v, want %d request(s)", st.name, originB, gotB, wantB)
		}
	}

	// A credential bound to A never leaves for another host through the
	// path: orgConsoleCall itself refuses, and B receives nothing.
	hostB := strings.TrimPrefix(other.URL, "http://")
	_, _, err = orgConsoleCall(context.Background(), orgConsoleConn{base: signedIn.URL, token: "sbo-at-x"}, http.MethodGet, "@"+hostB+"/api/org/me", nil)
	var ce *dashCallError
	if !errors.As(err, &ce) || ce.code != dashExitUsage {
		t.Errorf("a path naming another host: %v, want a usage refusal", err)
	}
	if got := other.take(); len(got) != 0 {
		t.Errorf("the other host received %v", got)
	}
}
