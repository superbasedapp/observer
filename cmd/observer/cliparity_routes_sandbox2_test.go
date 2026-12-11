//go:build !sbo_omit_agentaccess_relay && !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox_oci && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_processobs && !sbo_omit_codeintel && !sbo_omit_archive && !sbo_omit_security && !sbo_omit_security_trust

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// cliparity_routes_sandbox2_test.go pins the T18.3 routes of the sandbox and
// cloud-session verbs (cliparity_routes_sandbox2_*.go): every write needs a
// JSON body and the confirm token; the person-only writes refuse a request an
// AI agent's process sent before anything runs; the content, devcontainer
// and cloud-session routes answer what their verbs do.

const sandbox2TestKey = "sk_sandbox2_test_key"

// sandbox2Fixture is a config (the sandbox and container components on) and
// a mux of every T18.3 route, the caller answering who.
func sandbox2Fixture(t *testing.T, who string) (string, *http.ServeMux) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	cfg := "[observer]\ndb_path = \"" + filepath.ToSlash(filepath.Join(dir, "observer.db")) + "\"\n" +
		"\n[components]\nadd = [\"terminals\", \"isolation\", \"terminals.sandbox\", \"terminals.sandbox.oci\"]\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	env := cliTwinEnv{ConfigPath: cfgPath, Caller: func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) { return who, "" }}
	mux := http.NewServeMux()
	for _, rt := range cliTwinDashboardRoutes(env) {
		mux.HandleFunc(rt.Pattern, rt.Handler)
	}
	return cfgPath, mux
}

// sandbox2Do sends one request: a write with a JSON body and, unless
// noToken, the confirm double-submit; a GET with the token's header.
func sandbox2Do(t *testing.T, mux *http.ServeMux, method, path, body string, noToken bool, ctype string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if !noToken {
		tok := strings.Repeat("ef", 32)
		req.Header.Set(cliTwinConfirmHeader, tok)
		req.AddCookie(&http.Cookie{Name: cliTwinConfirmCookie, Value: tok})
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr.Code, rr.Body.String()
}

// sandbox2Writes are every POST route of the family.
var sandbox2Writes = []string{
	"/api/terminal/sandbox/sandhold/key",
	"/api/terminal/sandbox/content/fetch",
	"/api/terminal/sandbox/oci/devcontainer/accept",
	"/api/terminal/sandbox/oci/devcontainer/revoke",
	"/api/terminal/sandbox/oci/forget-engine",
	"/api/terminal/sandbox/oci/image/pull",
	"/api/terminal/sandbox/oci/image/prune",
	"/api/cloud-session/repo/init",
	"/api/cloud-session/repo/remove",
}

func TestCLITwinSandbox2WritesNeedJSONAndToken(t *testing.T) {
	_, mux := sandbox2Fixture(t, "")
	for _, p := range sandbox2Writes {
		if code, body := sandbox2Do(t, mux, "POST", p, `{}`, true, "application/json"); code != http.StatusForbidden {
			t.Errorf("%s without the confirm token: %d %s, want 403", p, code, body)
		}
		if code, body := sandbox2Do(t, mux, "POST", p, `x`, false, "text/plain"); code != http.StatusUnsupportedMediaType {
			t.Errorf("%s with a non-JSON body: %d %s, want 415", p, code, body)
		}
	}
}

func TestCLITwinSandbox2PersonOnly(t *testing.T) {
	_, mux := sandbox2Fixture(t, dashapi.InitiatorAgent)
	repo := t.TempDir()
	for _, c := range []struct{ path, body string }{
		{"/api/terminal/sandbox/sandhold/key", `{"name":"x"}`},
		{"/api/terminal/sandbox/oci/devcontainer/accept", `{"repo":"` + filepath.ToSlash(repo) + `","image":"x"}`},
		{"/api/cloud-session/repo/init", `{"agent":"claude-code","repo":"` + filepath.ToSlash(repo) + `","dry_run":true}`},
		{"/api/cloud-session/repo/remove", `{"agent":"claude-code","repo":"` + filepath.ToSlash(repo) + `"}`},
	} {
		code, body := sandbox2Do(t, mux, "POST", c.path, c.body, false, "application/json")
		if code != http.StatusForbidden || !strings.Contains(body, "agent_initiated") {
			t.Errorf("%s from an agent: %d %s, want 403 agent_initiated", c.path, code, body)
		}
	}
	// An agent's reads and the unguarded writes still run (they refuse for
	// their own reasons, not the caller).
	if code, body := sandbox2Do(t, mux, "GET", "/api/terminal/sandbox/content/status", "", false, ""); code != 200 || strings.Contains(body, "agent_initiated") {
		t.Errorf("content status from an agent: %d %s", code, body)
	}
	entries, _ := os.ReadDir(repo)
	if len(entries) != 0 {
		t.Errorf("a refused init wrote %v", entries)
	}
}

// sandbox2Node is a fake SandHold node for whoami and key.
type sandbox2Node struct {
	mu    sync.Mutex
	calls []string
	got   map[string]any
}

func (n *sandbox2Node) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.calls = append(n.calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("X-API-Key") != sandbox2TestKey {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		n.got = in
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/whoami":
			_, _ = io.WriteString(w, `{"org":"o1","user":"alice","admin":true,"via":"key","keyId":"k1","account":"org","orgName":"Acme"}`)
		case r.Method == "POST" && r.URL.Path == "/v1/keys":
			_, _ = io.WriteString(w, `{"id":"k2","key":"sk_new_minted","expiresAt":"2027-01-01T00:00:00Z"}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	})
}

func TestCLITwinSandbox2SandholdRoutes(t *testing.T) {
	_, mux := sandbox2Fixture(t, "")
	n := &sandbox2Node{}
	srv := httptest.NewServer(n.handler(t))
	t.Cleanup(srv.Close)
	saved := sandholdLookupEnv
	sandholdLookupEnv = func(k string) (string, bool) {
		switch k {
		case sandhold.EnvKey:
			return sandbox2TestKey, true
		case sandhold.EnvURL:
			return srv.URL, true
		}
		return "", false
	}
	t.Cleanup(func() { sandholdLookupEnv = saved })

	// whoami: a GET that calls the node needs the token's header.
	if code, _ := sandbox2Do(t, mux, "GET", "/api/terminal/sandbox/sandhold/whoami", "", true, ""); code != http.StatusForbidden {
		t.Fatalf("whoami without the token: %d", code)
	}
	code, body := sandbox2Do(t, mux, "GET", "/api/terminal/sandbox/sandhold/whoami", "", false, "")
	if code != 200 || !strings.Contains(body, `"user":"alice"`) || strings.Contains(body, sandbox2TestKey) {
		t.Fatalf("whoami: %d %s", code, body)
	}

	// key: the new key comes back once; the connection's key never does.
	code, body = sandbox2Do(t, mux, "POST", "/api/terminal/sandbox/sandhold/key", `{"name":"ci","ttl":"48h"}`, false, "application/json")
	if code != 200 || !strings.Contains(body, `"key":"sk_new_minted"`) || strings.Contains(body, sandbox2TestKey) {
		t.Fatalf("key: %d %s", code, body)
	}
	if n.got["name"] != "ci" || n.got["ttlSeconds"] != float64(48*3600) {
		t.Errorf("key body at the node: %v", n.got)
	}
	if code, _ := sandbox2Do(t, mux, "POST", "/api/terminal/sandbox/sandhold/key", `{"ttl":"soon"}`, false, "application/json"); code != http.StatusBadRequest {
		t.Errorf("a bad ttl: %d", code)
	}

	// A label with a control character is the verb's refusal too.
	if code, _ := sandbox2Do(t, mux, "POST", "/api/terminal/sandbox/sandhold/key", `{"name":"a\u0007b"}`, false, "application/json"); code != http.StatusBadRequest {
		t.Errorf("a label with a control character: %d", code)
	}
}

func TestCLITwinSandbox2ContentRoutes(t *testing.T) {
	cfgPath, mux := sandbox2Fixture(t, "")
	code, body := sandbox2Do(t, mux, "GET", "/api/terminal/sandbox/content/status", "", false, "")
	if code != 200 || !strings.Contains(body, "sandbox.image") {
		t.Fatalf("content status: %d %s", code, body)
	}
	// The route's lines are the verb's.
	out, err := runCLITwinVerb(t, cfgPath, "sandbox", "content", "status")
	if err != nil {
		t.Fatalf("the verb: %v\n%s", err, out)
	}
	var reply struct{ Lines []string }
	if err := json.Unmarshal([]byte(body), &reply); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(reply.Lines, "\n") + "\n"; got != out {
		t.Errorf("route lines %q, verb printed %q", got, out)
	}
	if code, _ := sandbox2Do(t, mux, "POST", "/api/terminal/sandbox/content/fetch", `{"kind":"nope"}`, false, "application/json"); code != http.StatusBadRequest {
		t.Errorf("an unknown kind: %d", code)
	}
}

func TestCLITwinSandbox2OCIRoutes(t *testing.T) {
	_, mux := sandbox2Fixture(t, "")
	repo := t.TempDir()
	// A relative repository is refused before anything is read.
	if code, _ := sandbox2Do(t, mux, "GET", "/api/terminal/sandbox/oci/devcontainer?repo=rel", "", false, ""); code != http.StatusBadRequest {
		t.Errorf("a relative repo: %d", code)
	}
	// The verb's own refusal (the config does not allow a .devcontainer
	// image) comes back as is.
	code, body := sandbox2Do(t, mux, "GET", "/api/terminal/sandbox/oci/devcontainer?repo="+filepath.ToSlash(repo), "", false, "")
	if code != http.StatusBadRequest || !strings.Contains(body, "allow_devcontainer_image") {
		t.Errorf("preview with the image not allowed: %d %s", code, body)
	}
	if code, _ := sandbox2Do(t, mux, "POST", "/api/terminal/sandbox/oci/devcontainer/accept", `{"repo":"`+filepath.ToSlash(repo)+`"}`, false, "application/json"); code != http.StatusBadRequest {
		t.Errorf("accept with no image named: %d", code)
	}
	code, body = sandbox2Do(t, mux, "POST", "/api/terminal/sandbox/oci/devcontainer/revoke", `{"repo":"`+filepath.ToSlash(repo)+`"}`, false, "application/json")
	if code != 200 || !strings.Contains(body, `"revoked":true`) {
		t.Errorf("revoke: %d %s", code, body)
	}

	// image pull runs in the background; the GET reports its lines.
	savedPull, savedPrune := ociImagePullFn, ociImagePruneFn
	t.Cleanup(func() { ociImagePullFn, ociImagePruneFn = savedPull, savedPrune })
	release := make(chan struct{})
	ociImagePullFn = func(_ context.Context, _ string, emit func(string)) error {
		emit("pulling")
		<-release
		emit("Pulled.")
		return nil
	}
	ociImagePruneFn = func(_ context.Context, _ string, emit func(string)) error {
		emit("Nothing Observer pulled is revoked.")
		return nil
	}
	if code, body := sandbox2Do(t, mux, "POST", "/api/terminal/sandbox/oci/image/pull", `{}`, false, "application/json"); code != http.StatusAccepted || !strings.Contains(body, `"running"`) {
		t.Fatalf("pull start: %d %s", code, body)
	}
	if code, _ := sandbox2Do(t, mux, "POST", "/api/terminal/sandbox/oci/image/pull", `{}`, false, "application/json"); code != http.StatusConflict {
		t.Errorf("a second pull while one runs: %d", code)
	}
	close(release)
	for i := 0; i < 200; i++ {
		_, body = sandbox2Do(t, mux, "GET", "/api/terminal/sandbox/oci/image/pull", "", false, "")
		if strings.Contains(body, `"done"`) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(body, `"done"`) || !strings.Contains(body, "Pulled.") {
		t.Fatalf("pull state: %s", body)
	}
	code, body = sandbox2Do(t, mux, "POST", "/api/terminal/sandbox/oci/image/prune", `{}`, false, "application/json")
	if code != 200 || !strings.Contains(body, "Nothing Observer pulled is revoked.") {
		t.Errorf("prune: %d %s", code, body)
	}
}

func TestCLITwinSandbox2CloudSessionRoutes(t *testing.T) {
	_, mux := sandbox2Fixture(t, "")
	code, body := sandbox2Do(t, mux, "GET", "/api/cloud-session/repo/agents", "", false, "")
	if code != 200 || !strings.Contains(body, "claude-code") {
		t.Fatalf("agents: %d %s", code, body)
	}
	if code, _ := sandbox2Do(t, mux, "POST", "/api/cloud-session/repo/init", `{"agent":"claude-code","repo":"rel"}`, false, "application/json"); code != http.StatusBadRequest {
		t.Errorf("a relative repo: %d", code)
	}
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A dry run (hand pins, so no registry call) prints the diff and writes
	// nothing.
	initBody := func(dry bool) string {
		b, _ := json.Marshal(map[string]any{"agent": "claude-code", "repo": repo, "install_source": "release", "observer_version": "v1.2.3", "destination": "node", "dry_run": dry})
		return string(b)
	}
	code, body = sandbox2Do(t, mux, "POST", "/api/cloud-session/repo/init", initBody(true), false, "application/json")
	if code != 200 || !strings.Contains(body, "dry run: nothing written") {
		t.Fatalf("init dry run: %d %s", code, body)
	}
	if entries, _ := os.ReadDir(repo); len(entries) != 1 {
		t.Fatalf("a dry run wrote %v", entries)
	}
	code, body = sandbox2Do(t, mux, "POST", "/api/cloud-session/repo/init", initBody(false), false, "application/json")
	if code != 200 || !strings.Contains(body, "written in") {
		t.Fatalf("init: %d %s", code, body)
	}
	if entries, _ := os.ReadDir(repo); len(entries) < 2 {
		t.Fatalf("init wrote nothing: %v", entries)
	}
	rm, _ := json.Marshal(map[string]any{"agent": "claude-code", "repo": repo})
	code, body = sandbox2Do(t, mux, "POST", "/api/cloud-session/repo/remove", string(rm), false, "application/json")
	if code != 200 || !strings.Contains(body, "output") {
		t.Fatalf("remove: %d %s", code, body)
	}
}
