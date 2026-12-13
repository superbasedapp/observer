package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/keystore"
)

// TestOrgConsoleCookieLoginStoresTheCLIsOwnSession (v1.49.2 round 3,
// review R2-S3): `login --cookie` sends the pasted cookie to the org
// server's exchange and stores the session it answers, never the pasted
// one. An older server (404) gets the pasted cookie stored with a note; a
// cookie that is already the CLI's (409 already_cli) is stored as given; a
// refusal stores nothing.
func TestOrgConsoleCookieLoginStoresTheCLIsOwnSession(t *testing.T) {
	origCall := orgConsoleCall
	t.Cleanup(func() { orgConsoleCall = origCall })
	const pasted = "browser-raw"
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		wantValue string // "" = nothing stored
		wantVia   string
		wantExit  int
		wantNote  string
	}{
		{"exchanged", http.StatusOK, `{"cookie_name":"__Host-sbo_org_session","session":"cli-raw","user_id":"u-1","method":"oidc"}`, "cli-raw", orgConsoleViaCookieCLI, 0, "your browser stays signed in"},
		{"older server", http.StatusNotFound, `404 page not found`, pasted, orgConsoleViaCookie, 0, "prefer --device"},
		{"already the CLI's", http.StatusConflict, `{"error":"already_cli"}`, pasted, orgConsoleViaCookieCLI, 0, ""},
		{"signed out", http.StatusUnauthorized, `{"error":"unauthorized"}`, "", "", dashExitRefused, "nothing stored"},
		{"a browser", http.StatusForbidden, `{"error":"cli_only"}`, "", "", dashExitRefused, "nothing stored"},
		{"no session in the answer", http.StatusOK, `{"cookie_name":"other","session":""}`, "", "", dashExitFailed, "nothing stored"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useOrgConsoleKeystore(t, &keystore.MemStore{})
			var calls []string
			orgConsoleCall = func(_ context.Context, c orgConsoleConn, method, path string, body []byte) (dashResponse, http.Header, error) {
				ck := ""
				if c.cookie != nil {
					ck = c.cookie.Name + "=" + c.cookie.Value
				}
				calls = append(calls, method+" "+path+" "+ck+" "+string(body))
				return dashResponse{Status: tc.status, Body: []byte(tc.body)}, http.Header{}, nil
			}
			sess := filepath.Join(t.TempDir(), "org-console-session")
			root := newRootCmd()
			root.SetArgs([]string{"org-console", "login", "--server=https://org.example", "--session-file", sess, "--cookie", "__Host-sbo_org_session=" + pasted})
			var out, errb strings.Builder
			root.SetOut(&out)
			root.SetErr(&errb)
			err := root.Execute()
			exit := 0
			var ec exitErr
			if errors.As(err, &ec) {
				exit = int(ec)
			} else if err != nil {
				exit = -1
			}
			if exit != tc.wantExit || !strings.Contains(errb.String(), tc.wantNote) {
				t.Fatalf("exit %d (%v), want %d; stderr %q, want it to say %q", exit, err, tc.wantExit, errb.String(), tc.wantNote)
			}
			if want := []string{"POST /api/org/me/cli-session __Host-sbo_org_session=" + pasted + " {}"}; strings.Join(calls, "|") != strings.Join(want, "|") {
				t.Fatalf("requests %q, want %q", calls, want)
			}
			if strings.Contains(out.String()+errb.String(), "cli-raw") {
				t.Fatalf("the session was printed: %q %q", out.String(), errb.String())
			}
			stored, rerr := readOrgConsoleSession(sess)
			if tc.wantValue == "" {
				if _, serr := os.Stat(sess); !errors.Is(serr, os.ErrNotExist) {
					t.Fatalf("a refusal stored a session: %+v (%v)", stored, rerr)
				}
				return
			}
			if rerr != nil || stored.Value != tc.wantValue || stored.Via != tc.wantVia || stored.Origin != "https://org.example" {
				t.Fatalf("stored %+v (%v), want value %q via %q", stored, rerr, tc.wantValue, tc.wantVia)
			}
		})
	}
}
