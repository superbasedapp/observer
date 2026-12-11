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

// TestOrgConsoleSessionFileFormat pins what a session file holds: the
// cookie, then the origin it was signed in at; a file an older CLI wrote
// (the cookie alone) reads with no origin.
func TestOrgConsoleSessionFileFormat(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in, name, value, origin string
		ok                      bool
	}{
		{formatOrgConsoleSession("sbo_org_session=abc", "https://org.example"), "sbo_org_session", "abc", "https://org.example", true},
		{"__Host-sbo_org_session=x\r\norigin=http://127.0.0.1:8443\r\n", "__Host-sbo_org_session", "x", "http://127.0.0.1:8443", true},
		{"sbo_org_session=old\n", "sbo_org_session", "old", "", true},
		{"no-equals\n", "", "", "", false},
		{"=x\norigin=https://org.example\n", "", "", "", false},
		{"", "", "", "", false},
	}
	for _, tc := range cases {
		c, origin, ok := parseOrgConsoleSession([]byte(tc.in))
		if ok != tc.ok {
			t.Errorf("%q: ok %v, want %v", tc.in, ok, tc.ok)
			continue
		}
		if ok && (c.Name != tc.name || c.Value != tc.value || origin != tc.origin) {
			t.Errorf("%q: %s=%s origin %q, want %s=%s origin %q", tc.in, c.Name, c.Value, origin, tc.name, tc.value, tc.origin)
		}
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
	if err != nil || string(b) != "sbo_org_session=member-session\norigin="+originA+"\n" {
		t.Fatalf("session file %q (%v)", b, err)
	}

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
	current := "sbo_org_session=member-session\norigin=" + originA + "\n"
	for _, st := range steps {
		enrolled = st.enroll
		t.Setenv("OBSERVER_ORG_URL", st.env)
		content := current
		if st.file != "" {
			content = st.file
		}
		if err := os.WriteFile(sess, []byte(content), 0o600); err != nil {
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
