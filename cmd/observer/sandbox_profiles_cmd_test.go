//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// sandbox_profiles_cmd_test.go pins `observer sandbox profiles` against a
// fake node reached with an environment key: writes are conditional
// (If-None-Match on a create, If-Match with the ETag read on an edit or a
// delete), a conflict says what to do, show names a profile's linked
// secrets and their hosts (never a value), and the key never reaches the
// output. The fake nodes here serve the route tests too.

const profilesTestKey = "sk_profiles_test_key"

// profilesFakeNode is one profile, "tools", that links GH_TOKEN (bound to
// github.com) and has one host of its own.
type profilesFakeNode struct {
	mu      sync.Mutex
	version int64
	exists  bool
	calls   []string
	saved   []map[string]any
}

func (n *profilesFakeNode) view(name string) string {
	v := profilesItoa(n.version)
	return `{"name":"` + name + `","owner":"alice","scope":"personal","mine":true,"version":` + v + `,"etag":"\"` + v + `\"",` +
		`"setup":{"isolation":"sealed","network":{"allow":["pypi.org"]},"packages":["jq"],"secrets":["GH_TOKEN"]},"about":"echo ` + profilesTestKey + `",` +
		`"secretLinks":[{"name":"GH_TOKEN","hosts":["github.com"],"bound":true}],` +
		`"network":{"mode":"allowlist","allow":["github.com","pypi.org"],"fromProfile":["pypi.org"],"fromSecrets":{"GH_TOKEN":["github.com"]}}}`
}

func (n *profilesFakeNode) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.calls = append(n.calls, r.Method+" "+r.URL.Path+" im="+r.Header.Get("If-Match")+" inm="+r.Header.Get("If-None-Match"))
		if r.Header.Get("X-API-Key") != profilesTestKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		etag := `"` + profilesItoa(n.version) + `"`
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/profiles":
			if !n.exists {
				_, _ = io.WriteString(w, `[]`)
				return
			}
			_, _ = io.WriteString(w, "["+n.view("tools")+"]")
		case r.Method == http.MethodGet && r.URL.Path == "/v1/profiles/tools":
			if !n.exists {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":"no profile tools"}`)
				return
			}
			_, _ = io.WriteString(w, n.view("tools"))
		case r.Method == http.MethodPut && r.URL.Path == "/v1/profiles/tools-2":
			b, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(b, &body)
			n.saved = append(n.saved, body)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, n.view("tools-2"))
		case r.Method == http.MethodPut && r.URL.Path == "/v1/profiles/tools":
			if r.Header.Get("If-None-Match") == "*" && n.exists {
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = io.WriteString(w, `{"error":"a profile called \"tools\" already exists","code":"profile_exists"}`)
				return
			}
			if im := r.Header.Get("If-Match"); im != "" && im != etag {
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = io.WriteString(w, `{"error":"the profile tools changed since you read it","fix":"reload it and save again","code":"profile_changed"}`)
				return
			}
			b, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(b, &body)
			n.saved = append(n.saved, body)
			created := !n.exists
			n.exists = true
			n.version++
			if created {
				w.WriteHeader(http.StatusCreated)
			}
			_, _ = io.WriteString(w, n.view("tools"))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/profiles/tools":
			if r.Header.Get("If-Match") != etag {
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = io.WriteString(w, `{"error":"changed","code":"profile_changed"}`)
				return
			}
			n.exists = false
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func profilesItoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

// sandholdTestNodeEnv points the row's credential at a fake node through
// SANDHOLD_URL and SANDHOLD_API_KEY, in a throwaway home.
func sandholdTestNodeEnv(t *testing.T, h http.Handler) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	saved := sandholdLookupEnv
	sandholdLookupEnv = func(k string) (string, bool) {
		switch k {
		case sandhold.EnvKey:
			return profilesTestKey, true
		case sandhold.EnvURL:
			return srv.URL, true
		}
		return "", false
	}
	t.Cleanup(func() { sandholdLookupEnv = saved })
}

func profilesRun(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newSandboxProfilesCmd()
	cmd.SetArgs(args)
	cmd.SetIn(strings.NewReader(""))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	if strings.Contains(out.String(), profilesTestKey) {
		t.Errorf("%v printed the key:\n%s", args, out.String())
	}
	if err != nil && strings.Contains(err.Error(), profilesTestKey) {
		t.Errorf("%v: the error carries the key: %v", args, err)
	}
	return out.String(), err
}

func TestSandboxProfilesCmd(t *testing.T) {
	n := &profilesFakeNode{}
	sandholdTestNodeEnv(t, n.handler(t))

	out, err := profilesRun(t, "ls")
	if err != nil || !strings.Contains(out, "No profiles yet") {
		t.Fatalf("empty ls: %v\n%s", err, out)
	}
	out, err = profilesRun(t, "create", "tools", "--isolation", "sealed", "--allow", "pypi.org", "--package", "jq", "--secret", "GH_TOKEN", "--env", "B=2", "--env", "A=1")
	if err != nil || !strings.Contains(out, "Created profile tools") || !strings.Contains(out, "Secret GH_TOKEN: bound to github.com") ||
		!strings.Contains(out, "Network a sandbox gets: github.com, pypi.org (its secrets add") {
		t.Fatalf("create: %v\n%s", err, out)
	}
	setup, _ := n.saved[0]["setup"].(map[string]any)
	if setup["isolation"] != "sealed" || setup["env"].(map[string]any)["A"] != "1" {
		t.Fatalf("create sent %v", n.saved[0])
	}
	if _, err := profilesRun(t, "create", "tools"); err == nil || !strings.Contains(err.Error(), "profiles edit tools") {
		t.Fatalf("a second create: %v", err)
	}
	if _, err := profilesRun(t, "create", "tools", "--open", "--no-network"); err == nil {
		t.Fatal("--open with --no-network was taken")
	}
	out, err = profilesRun(t, "ls")
	if err != nil || !strings.Contains(out, "tools") || !strings.Contains(out, "you") {
		t.Fatalf("ls: %v\n%s", err, out)
	}
	out, err = profilesRun(t, "show", "tools")
	if err != nil || !strings.Contains(out, "Secret GH_TOKEN: bound to github.com (the sandbox sees a placeholder)") ||
		!strings.Contains(out, "Network a sandbox gets: github.com, pypi.org") || !strings.Contains(out, "For: echo [redacted]") {
		t.Fatalf("show: %v\n%s", err, out)
	}
	// An edit keeps what it is not told and sends the ETag it read; a
	// stale --etag is refused before the save goes out.
	before := len(n.calls)
	if _, err := profilesRun(t, "edit", "tools", "--isolation", "vault", "--etag", `"9"`); err == nil || !strings.Contains(err.Error(), "changed since it was read") {
		t.Fatalf("a stale edit: %v", err)
	}
	for _, c := range n.calls[before:] {
		if strings.HasPrefix(c, "PUT ") {
			t.Fatalf("a stale edit went out: %s", c)
		}
	}
	out, err = profilesRun(t, "edit", "tools", "--isolation", "vault")
	if err != nil || !strings.Contains(out, "Saved profile tools") {
		t.Fatalf("edit: %v\n%s", err, out)
	}
	last := n.saved[len(n.saved)-1]
	if s, _ := last["setup"].(map[string]any); s["isolation"] != "vault" || s["secrets"] == nil {
		t.Fatalf("edit sent %v", last)
	}
	if out, err = profilesRun(t, "dup", "tools", "tools-2"); err != nil || !strings.Contains(out, "Copied tools to profile tools-2") {
		t.Fatalf("dup: %v\n%s", err, out)
	}
	if out, err = profilesRun(t, "rm", "tools", "--yes"); err != nil || !strings.Contains(out, "Deleted profile tools") {
		t.Fatalf("rm: %v\n%s", err, out)
	}
	for _, c := range n.calls {
		if (strings.HasPrefix(c, "PUT ") || strings.HasPrefix(c, "DELETE ")) && !strings.Contains(c, `im="`) && !strings.Contains(c, "inm=*") {
			t.Errorf("an unconditional write went out: %s", c)
		}
	}
}

// TestSandboxProfilesNoKeyInErrors: a refusal from the node is said with
// the credential taken out.
func TestSandboxProfilesNoKeyInErrors(t *testing.T) {
	sandholdTestNodeEnv(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"key `+profilesTestKey+` may not do that"}`)
	}))
	_, err := profilesRun(t, "ls")
	if err == nil || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("err = %v", err)
	}
}
