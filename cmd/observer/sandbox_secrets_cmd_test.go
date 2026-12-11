//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// sandbox_secrets_cmd_test.go pins `observer sandbox secrets` against a
// fake node: a value is read from standard input and goes only to the node,
// never back out (not in the output, not in an error); set needs --host or
// --plain (never both, never neither) and refuses a value on the command
// line before the node hears of it; rm asks first; the list carries hosts
// and bound state. The fake node serves the route tests too.

const secretsTestValue = "ghp_not-a-real-value-123"

type secretsFakeNode struct {
	mu    sync.Mutex
	calls []string
	puts  []map[string]any
	// echo makes the node's refusal of a save carry the value it was sent.
	echo bool
}

func (n *secretsFakeNode) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.calls = append(n.calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("X-API-Key") != profilesTestKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/secrets":
			_, _ = io.WriteString(w, `{"secrets":[{"name":"GH_TOKEN","hosts":["github.com"],"bound":true,"updatedAt":"2026-12-02T00:00:00Z","updatedBy":"root"},{"name":"NOTE","hosts":[],"bound":false,"updatedAt":"2026-12-02T00:00:00Z","updatedBy":"root"}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/secrets/GH_TOKEN":
			_, _ = io.WriteString(w, `{"name":"GH_TOKEN","hosts":["github.com"],"bound":true,"updatedAt":"2026-12-02T00:00:00Z","updatedBy":"root"}`)
		case r.Method == http.MethodPut && r.URL.Path == "/v1/secrets/GH_TOKEN":
			var body map[string]any
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &body)
			n.puts = append(n.puts, body)
			if n.echo {
				w.WriteHeader(http.StatusUnprocessableEntity)
				v, _ := body["value"].(string)
				msg, _ := json.Marshal("cannot keep " + v)
				_, _ = io.WriteString(w, `{"error":`+string(msg)+`,"code":"secret_hosts_beyond_ceiling"}`)
				return
			}
			w.WriteHeader(http.StatusCreated)
			if body["plain"] == true {
				_, _ = io.WriteString(w, `{"name":"GH_TOKEN","hosts":[],"bound":false,"warning":"the sandbox sees this secret's real value"}`)
				return
			}
			_, _ = io.WriteString(w, `{"name":"GH_TOKEN","hosts":["github.com"],"bound":true}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/secrets/GH_TOKEN":
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func secretsTestNode(t *testing.T) *secretsFakeNode {
	t.Helper()
	n := &secretsFakeNode{}
	sandholdTestNodeEnv(t, n.handler(t))
	return n
}

func secretsRun(t *testing.T, in string, args ...string) (string, error) {
	t.Helper()
	cmd := newSandboxSecretsCmd()
	cmd.SetArgs(args)
	cmd.SetIn(strings.NewReader(in))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	for _, leak := range []string{secretsTestValue, profilesTestKey} {
		if strings.Contains(out.String(), leak) {
			t.Errorf("%v printed a secret:\n%s", args, out.String())
		}
		if err != nil && strings.Contains(err.Error(), leak) {
			t.Errorf("%v: the error carries a secret: %v", args, err)
		}
	}
	return out.String(), err
}

func TestSandboxSecretsCmd(t *testing.T) {
	n := secretsTestNode(t)

	out, err := secretsRun(t, "", "ls")
	if err != nil || !strings.Contains(out, "bound to github.com") || !strings.Contains(out, "plain") {
		t.Fatalf("ls: %v\n%s", err, out)
	}
	out, err = secretsRun(t, "", "show", "GH_TOKEN")
	if err != nil || !strings.Contains(out, "bound to github.com") || strings.Contains(out, "Warning") {
		t.Fatalf("show: %v\n%s", err, out)
	}
	// Refused before the node hears of it: neither, both, a value as an
	// argument, a bad name, a value pasted in the name's place (never
	// echoed back).
	for _, args := range [][]string{
		{"set", "GH_TOKEN"},
		{"set", "GH_TOKEN", "--plain", "--host", "github.com"},
		{"set", "GH_TOKEN", secretsTestValue, "--host", "github.com"},
		{"set", "9BAD", "--host", "github.com"},
		{"set", secretsTestValue, "--host", "github.com"},
		{"show", secretsTestValue},
		{"rm", secretsTestValue, "--yes"},
	} {
		before := len(n.calls)
		out, err := secretsRun(t, secretsTestValue+"\n", args...)
		if err == nil {
			t.Errorf("%v was not refused", args)
		}
		if len(n.calls) != before {
			t.Errorf("%v reached the node", args)
		}
		if strings.Contains(out, secretsTestValue) || (err != nil && strings.Contains(err.Error(), secretsTestValue)) {
			t.Errorf("%v echoed the value: %v\n%s", args, err, out)
		}
	}
	// A value under 4 bytes is refused before the node hears of it.
	before := len(n.calls)
	if _, err := secretsRun(t, "abc\n", "set", "GH_TOKEN", "--host", "github.com"); err == nil || !strings.Contains(err.Error(), "under 4 bytes") {
		t.Errorf("a short value: %v", err)
	}
	if len(n.calls) != before {
		t.Errorf("a short value reached the node")
	}
	if _, err := secretsRun(t, "", "set", "GH_TOKEN", "--host", "github.com"); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("an empty value: %v", err)
	}
	out, err = secretsRun(t, secretsTestValue+"\n", "set", "GH_TOKEN", "--host", "github.com")
	if err != nil || !strings.Contains(out, "bound to github.com") {
		t.Fatalf("set: %v\n%s", err, out)
	}
	if len(n.puts) != 1 || n.puts[0]["value"] != secretsTestValue || n.puts[0]["plain"] != nil {
		t.Fatalf("the node got %d saves", len(n.puts))
	}
	if hs, _ := n.puts[0]["hosts"].([]any); len(hs) != 1 || hs[0] != "github.com" {
		t.Fatalf("hosts sent: %v", n.puts[0]["hosts"])
	}
	out, err = secretsRun(t, secretsTestValue, "set", "GH_TOKEN", "--plain")
	if err != nil || !strings.Contains(out, "Warning:") || n.puts[1]["plain"] != true || n.puts[1]["hosts"] != nil {
		t.Fatalf("plain: %v\n%s", err, out)
	}
	// A node that echoes the value in a refusal: the error says it
	// redacted (secretsRun fails the test on a leak).
	n.echo = true
	if _, err := secretsRun(t, secretsTestValue, "set", "GH_TOKEN", "--host", "github.com"); err == nil {
		t.Fatal("the refused save was not an error")
	}
	n.echo = false
	if _, err := secretsRun(t, "", "rm", "GH_TOKEN"); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("rm without --yes: %v", err)
	}
	if out, err := secretsRun(t, "", "rm", "GH_TOKEN", "--yes"); err != nil || !strings.Contains(out, "Deleted") {
		t.Fatalf("rm: %v %s", err, out)
	}
}

// TestSecretReadValueBounded: a value over the bound is refused, not cut.
func TestSecretReadValueBounded(t *testing.T) {
	if _, err := secretReadValue(strings.NewReader(strings.Repeat("x", secretValueMax+1)), io.Discard, "X"); err == nil {
		t.Fatal("an oversized value was taken")
	}
	if v, err := secretReadValue(strings.NewReader("abc\r\n"), io.Discard, "X"); err != nil || v != "abc" {
		t.Fatalf("v = %q, %v", v, err)
	}
}
