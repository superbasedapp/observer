package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestOrgConsoleLoginDevice drives `org-console login --device` against a
// stubbed org server: the code, a pending poll, then the session, stored
// 0600 like `login`; a refusal is exit 4; --device with a password is usage.
func TestOrgConsoleLoginDevice(t *testing.T) {
	origCall, origSleep := orgConsoleCall, orgConsoleDeviceSleep
	t.Cleanup(func() { orgConsoleCall, orgConsoleDeviceSleep = origCall, origSleep })
	orgConsoleDeviceSleep = func(context.Context, time.Duration) error { return nil }
	var paths []string
	polls, deny := 0, false
	orgConsoleCall = func(_ context.Context, c orgConsoleConn, method, path string, body []byte) (dashResponse, http.Header, error) {
		if c.token != "" || c.cookie != nil {
			t.Errorf("%s sent a credential", path)
		}
		paths = append(paths, method+" "+path)
		switch path {
		case "/api/org/device/code":
			if polls == 0 && !strings.Contains(string(body), `"client_id":"test cli"`) {
				t.Errorf("code body %s", body)
			}
			return dashResponse{Status: 200, Body: []byte(`{"device_code":"dc","user_code":"BCDF-GHJK","verification_uri_complete":"https://org.example/me/device?code=BCDF-GHJK","expires_in":600,"interval":5}`)}, nil, nil
		case "/api/org/device/token":
			if !strings.Contains(string(body), `"device_code":"dc"`) {
				t.Errorf("token body %s", body)
			}
			polls++
			if deny {
				return dashResponse{Status: 400, Body: []byte(`{"error":"access_denied"}`)}, nil, nil
			}
			if polls == 1 {
				return dashResponse{Status: 400, Body: []byte(`{"error":"authorization_pending"}`)}, nil, nil
			}
			return dashResponse{Status: 200, Body: []byte(`{"cookie_name":"__Host-sbo_org_session","session":"sess-raw","user_id":"u-1","method":"device","expires_at":"2026-12-07T00:00:00Z"}`)}, nil, nil
		}
		return dashResponse{Status: 404}, nil, nil
	}
	dir := t.TempDir()
	sess := filepath.Join(dir, "cfg", "org-console-session")
	run := func(args ...string) (error, string, string) {
		root := newRootCmd()
		root.SetArgs(append([]string{"org-console", "login", "--server=https://org.example", "--session-file", sess}, args...))
		var out, errb strings.Builder
		root.SetOut(&out)
		root.SetErr(&errb)
		err := root.Execute()
		return err, out.String(), errb.String()
	}
	err, out, errOut := run("--device", "--client", "test cli")
	if err != nil || !strings.Contains(errOut, "BCDF-GHJK") || !strings.Contains(errOut, "/me/device?code=BCDF-GHJK") || !strings.Contains(out, `"method":"device"`) || strings.Contains(out+errOut, "sess-raw") {
		t.Fatalf("login --device: %v out %q err %q", err, out, errOut)
	}
	b, rerr := os.ReadFile(sess)
	st, serr := os.Stat(sess)
	if rerr != nil || serr != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) || string(b) != formatOrgConsoleSession(orgConsoleSession{CookieName: "__Host-sbo_org_session", Record: orgConsoleSessionRecord(sess), Origin: "https://org.example", Via: orgConsoleViaDevice}) {
		t.Fatalf("session file %q %v %v", b, rerr, serr)
	}
	if stored, err := readOrgConsoleSession(sess); err != nil || stored.Value != "sess-raw" {
		t.Fatalf("stored session %+v (%v)", stored, err)
	}
	if len(paths) != 3 {
		t.Fatalf("requests %v", paths)
	}
	deny = true
	err, _, _ = run("--device")
	var ec exitErr
	if !errors.As(err, &ec) || int(ec) != dashExitRefused {
		t.Fatalf("denied: %v, want exit %d", err, dashExitRefused)
	}
	err, _, _ = run("--device", "--email", "a@b.c", "--password-stdin")
	if !errors.As(err, &ec) || int(ec) != dashExitUsage {
		t.Fatalf("--device with a password: %v, want usage", err)
	}
}
