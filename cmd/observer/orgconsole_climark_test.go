package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestOrgConsolePasswordLoginMarksTheSessionAsTheCLIs is ORG-S4 round 2
// (review S6): the CLI's password sign-in says it is the CLI ("client":
// "cli"), so the org server marks the session and device approval refuses
// it by kind.
func TestOrgConsolePasswordLoginMarksTheSessionAsTheCLIs(t *testing.T) {
	var mu sync.Mutex
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/org/local-login" {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			got = body
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "sbo_org_session", Value: "s", Path: "/"})
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)

	orig := orgConsoleEnrolledURL
	t.Cleanup(func() { orgConsoleEnrolledURL = orig })
	orgConsoleEnrolledURL = func() string { return "" }
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("OBSERVER_ORG_TOKEN", "")
	t.Setenv("OBSERVER_ORG_URL", "")
	t.Setenv("OBSERVER_ORG_SESSION_FILE", filepath.Join(dir, "org-console-session"))

	root := newRootCmd()
	root.SetArgs([]string{"org-console", "login", "--server=" + srv.URL, "--email", "m@org.example", "--password-stdin"})
	root.SetIn(strings.NewReader("pw\n"))
	root.SetOut(&strings.Builder{})
	var errb strings.Builder
	root.SetErr(&errb)
	if err := root.Execute(); err != nil {
		t.Fatalf("login: %v: %s", err, errb.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if got["client"] != "cli" || got["email"] != "m@org.example" {
		t.Fatalf("login body %v, want client=cli", got)
	}
}
