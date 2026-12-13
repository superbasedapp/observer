package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// fakeStaffConsole is a staff console's device login and write routes.
type fakeStaffConsole struct {
	mu      sync.Mutex
	polls   int
	calls   []string // "METHOD path cookie csrf body"
	status  int      // the write answer's status
	answer  string
	revoked bool
}

func (f *fakeStaffConsole) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/staff/auth/device/code":
			_, _ = io.WriteString(w, `{"device_code":"dc-secret","user_code":"BCDF-GHJK","verification_uri":"http://x/staff/device","verification_uri_complete":"http://x/staff/device?code=BCDF-GHJK","expires_in":600,"interval":3}`)
		case "/staff/auth/device/token":
			if !strings.Contains(string(body), `"device_code":"dc-secret"`) {
				t.Errorf("token poll body %s", body)
			}
			f.polls++
			if f.polls == 1 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"authorization_pending"}`)
				return
			}
			_, _ = io.WriteString(w, `{"session":"sess-raw","cookie_name":"__Host-sbci-staff","csrf_token":"csrf-raw","csrf_header":"X-SBCI-Staff-CSRF","staff_id":"11111111-1111-4111-8111-111111111111","display_name":"Ops One","role":"ops","method":"device","fresh_until":"2026-12-06T12:15:00Z","expires_at":"2026-12-06T20:00:00Z"}`)
		case "/staff/auth/logout":
			c, _ := r.Cookie("__Host-sbci-staff")
			if c == nil || c.Value != "sess-raw" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			f.revoked = true
			w.WriteHeader(http.StatusNoContent)
		default:
			cookie := ""
			if c, err := r.Cookie("__Host-sbci-staff"); err == nil {
				cookie = c.Value
			}
			f.calls = append(f.calls, r.Method+" "+r.URL.EscapedPath()+" "+cookie+" "+r.Header.Get("X-SBCI-Staff-CSRF")+" "+string(body))
			w.WriteHeader(f.status)
			_, _ = io.WriteString(w, f.answer)
		}
	})
}

func runStaff(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	root := newRootCmd()
	root.SetArgs(append([]string{"staff"}, args...))
	var out, errb strings.Builder
	root.SetOut(&out)
	root.SetErr(&errb)
	root.SetIn(strings.NewReader(""))
	err := root.Execute()
	if err == nil {
		return 0, out.String(), errb.String()
	}
	var ee *exitCodeError
	if errors.As(err, &ee) {
		return ee.code, out.String(), errb.String() + ee.msg
	}
	return 1, out.String(), errb.String() + err.Error()
}

// TestStaffDeviceLoginWritesAndLogout runs `staff login` against a fake
// console (pending, then the session), checks the stored file (0600, the
// session's fields), every write verb's request (cookie, CSRF header,
// reason, path, body), the usage refusals, the exit codes and `staff
// logout`.
func TestStaffDeviceLoginWritesAndLogout(t *testing.T) {
	f := &fakeStaffConsole{status: 200, answer: `{"ok":true}`}
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	origSleep := staffSleep
	t.Cleanup(func() { staffSleep = origSleep })
	staffSleep = func(context.Context, time.Duration) error { return nil }
	sess := filepath.Join(t.TempDir(), "cfg", "sbo-staff-session-v1.json")

	code, out, errOut := runStaff(t, "login", "--url", srv.URL, "--session-file", sess, "--client", "test cli")
	if code != 0 || !strings.Contains(errOut, "BCDF-GHJK") || !strings.Contains(errOut, "/staff/device?code=BCDF-GHJK") || !strings.Contains(out, "Ops One") {
		t.Fatalf("login: exit %d out %q err %q", code, out, errOut)
	}
	if strings.Contains(out, "sess-raw") || strings.Contains(out, "csrf-raw") || strings.Contains(errOut, "sess-raw") {
		t.Fatal("login printed a secret")
	}
	st, err := os.Stat(sess)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("session file %v %v, want 0600", st, err)
	}
	raw, _ := os.ReadFile(sess)
	var stored staffSessionFile
	if json.Unmarshal(raw, &stored) != nil || stored.BaseURL != srv.URL || stored.StaffID == "" || stored.SecretRecord == "" {
		t.Fatalf("stored session %s", raw)
	}
	// The secrets are in the keystore, not in the file (fork review CLD-2).
	if strings.Contains(string(raw), "sess-raw") || strings.Contains(string(raw), "csrf-raw") {
		t.Fatalf("the session file holds a secret: %s", raw)
	}
	if loaded, err := readStaffSession(sess); err != nil || loaded.Session != "sess-raw" || loaded.CSRFToken != "csrf-raw" {
		t.Fatalf("readStaffSession = %+v, %v", loaded, err)
	}

	sf := "--session-file=" + sess
	cases := []struct {
		args []string
		exit int
		want string // the request the console saw ("" = none)
	}{
		{
			[]string{"availability", "set", "components", "codeintel", "--value", `{"reach":"off"}`, "--reason", "incident 9", sf},
			0,
			`PUT /staff/api/availability/components/codeintel sess-raw csrf-raw {"reason":"incident 9","value":{"reach":"off"}}`,
		},
		{[]string{"availability", "set", "components", "codeintel", "--value", `{"reach":"off"}`, sf}, 2, ""},
		{[]string{"availability", "set", "components", "codeintel", "--value", `[1]`, "--reason", "r", sf}, 2, ""},
		{[]string{"availability", "delete", "components", "codeintel", "--reason", "r", sf}, 2, ""},
		{
			[]string{"availability", "delete", "components", "codeintel", "--reason", "r", "--yes", sf},
			0,
			`DELETE /staff/api/availability/components/codeintel sess-raw csrf-raw {"reason":"r"}`,
		},
		{[]string{"availability", "issue", "--reason", "r", "--yes", sf}, 2, ""},
		{
			[]string{"availability", "issue", "--inputs-digest", "abc", "--base-version", "4", "--reason", "r", "--yes", sf},
			0,
			`POST /staff/api/availability/issue sess-raw csrf-raw {"base_version":4,"inputs_digest":"abc","reason":"r"}`,
		},
		{
			[]string{"availability", "cancel", "req-1", "--reason", "r", "--yes", sf},
			0,
			`POST /staff/api/availability/issue/req-1/cancel sess-raw csrf-raw {"reason":"r"}`,
		},
		{
			[]string{"orgs", "component", "set", "o-1", "org.security", "--on", "--reason", "r", sf},
			0,
			`PUT /staff/api/orgs/o-1/components/org.security sess-raw csrf-raw {"on":true,"reason":"r"}`,
		},
		{[]string{"orgs", "component", "set", "o-1", "org.security", "--off", "--reason", "r", sf}, 2, ""},
		{[]string{"orgs", "component", "set", "o-1", "org.security", "--reason", "r", sf}, 2, ""},
		{[]string{"orgs", "component", "set", "o/1", "org.security", "--on", "--reason", "r", sf}, 2, ""},
		{[]string{"availability", "cancel", "req-1", "--reason", "r", "--yes", "--session-file", filepath.Join(t.TempDir(), "none")}, 4, ""},
	}
	for _, tc := range cases {
		f.calls = nil
		got, _, msg := runStaff(t, tc.args...)
		if got != tc.exit {
			t.Errorf("%v: exit %d (%s), want %d", tc.args, got, msg, tc.exit)
		}
		switch {
		case tc.want == "" && len(f.calls) != 0:
			t.Errorf("%v: sent %v, want nothing", tc.args, f.calls)
		case tc.want != "" && (len(f.calls) != 1 || f.calls[0] != tc.want):
			t.Errorf("%v: sent %v, want %q", tc.args, f.calls, tc.want)
		}
	}

	// The console's refusals map onto the exit codes, with a hint for a
	// stale approval.
	for _, tc := range []struct {
		status int
		answer string
		exit   int
		hint   string
	}{
		{403, `{"code":"reauth_required"}`, 4, "staff login` again"},
		{401, `{"code":"unauthorized"}`, 4, "session ended"},
		{409, `{"code":"no_change"}`, 4, ""},
		{404, `{"code":"not_found"}`, 3, ""},
		{400, `{"code":"invalid_input"}`, 1, ""},
		{503, `{"code":"staff_unavailable"}`, 5, ""},
	} {
		f.status, f.answer = tc.status, tc.answer
		got, out, msg := runStaff(t, "availability", "set", "components", "codeintel", "--value", `{}`, "--reason", "r", sf)
		if got != tc.exit || !strings.Contains(out, tc.answer[1 : len(tc.answer)-1][:6]) || !strings.Contains(msg, tc.hint) {
			t.Errorf("HTTP %d: exit %d out %q msg %q, want %d and hint %q", tc.status, got, out, msg, tc.exit, tc.hint)
		}
	}

	// logout revokes the row and removes the file.
	if got, _, msg := runStaff(t, "logout", sf); got != 0 || !f.revoked {
		t.Fatalf("logout: exit %d %s revoked=%v", got, msg, f.revoked)
	}
	if _, err := os.Stat(sess); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("session file after logout: %v", err)
	}
	if _, err := openStaffKeystore(sess).Get(stored.SecretRecord); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("keystore record after logout: %v", err)
	}
	// A console that does not answer is exit 5.
	srv.Close()
	if got, _, _ := runStaff(t, "login", "--url", srv.URL, "--session-file", sess); got != 5 {
		t.Errorf("login to a closed console: exit %d, want 5", got)
	}
	// Plain http off loopback is refused before anything is sent.
	if got, _, _ := runStaff(t, "login", "--url", "http://staff.example", "--session-file", sess); got != 2 {
		t.Errorf("login over plain http to a remote host: exit %d, want 2", got)
	}
}

// TestEveryStaffWriteVerbIsGuarded pins R-115 to the staff console: every
// staff console route that changes something (a non-GET row of
// staffConsoleParity with a verb) and the login are denied to an agent's
// shell, and every verb of staffWriteVerbs has a parity row. A new write
// verb with no guard row fails here.
func TestEveryStaffWriteVerbIsGuarded(t *testing.T) {
	e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	verdict := func(line string) policy.Verdict {
		return e.Evaluate(policy.Event{Kind: policy.KindShellExec, ActionType: "run_command", Target: line, Cwd: "/home/u/p", ProjectRoot: "/home/u/p"})
	}
	inParity := map[string]bool{}
	for route, row := range staffConsoleParity {
		if row.Verb == "" {
			continue
		}
		inParity[row.Verb] = true
		if strings.HasPrefix(route, "GET ") || row.Verb == "staff logout" {
			continue
		}
		line := "observer-cloud " + row.Verb + " a b --reason r --yes"
		if v := verdict(line); v.RuleID != "R-115" || v.Decision != policy.DecisionDeny {
			t.Errorf("%s (%s): guard verdict %s/%s, want R-115 deny: add the verb to observerCloudStaffGuarded (internal/policy/rules_staffconsole.go)", line, route, v.RuleID, v.Decision)
		}
	}
	for _, v := range staffWriteVerbs {
		if !inParity["staff "+v.Path] {
			t.Errorf("write verb staff %s has no staffConsoleParity row", v.Path)
		}
	}
	for _, line := range []string{"observer-cloud staff availability list", "observer-cloud staff log", "observer-cloud staff logout"} {
		if v := verdict(line); v.Decision == policy.DecisionDeny {
			t.Errorf("%s: denied (%s), want allowed", line, v.RuleID)
		}
	}
}
