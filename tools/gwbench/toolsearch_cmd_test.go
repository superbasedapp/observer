package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/tools/gwbench/toolsearch"
)

// TestToolSearchCommandOffline: `gwbench toolsearch offline` prints the
// labelled table and writes results.json and trace.json equal to the
// committed golden.
func TestToolSearchCommandOffline(t *testing.T) {
	dir := t.TempDir()
	var out, errb bytes.Buffer
	if err := dispatch([]string{"toolsearch", "offline", "--out", dir}, &out, &errb); err != nil {
		t.Fatalf("%v\n%s", err, errb.String())
	}
	for _, want := range []string{"first to publish on our own suite (not a beat)", "   508 ", "D-22"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("table lacks %q:\n%s", want, out.String())
		}
	}
	got, err := os.ReadFile(filepath.Join(dir, "results.json"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("toolsearch", "testdata", "offline.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("results.json differs from toolsearch/testdata/offline.golden.json")
	}
	if _, err := os.Stat(filepath.Join(dir, "trace.json")); err != nil {
		t.Fatal(err)
	}
	// --fixture and --sizes.
	fx := filepath.Join(dir, "small.json")
	b, _ := toolsearch.Generate(1, 20)
	if err := os.WriteFile(fx, b, 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := dispatch([]string{"toolsearch", "offline", "--fixture", fx, "--sizes", "10,20", "--out", ""}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "small.json (20 synthetic tools") {
		t.Fatalf("custom fixture:\n%s", out.String())
	}
	for _, bad := range [][]string{{"toolsearch"}, {"toolsearch", "nope"}, {"toolsearch", "offline", "--sizes", "x"}, {"toolsearch", "offline", "--sizes", "9999", "--out", ""}} {
		if err := dispatch(bad, &out, &errb); err == nil {
			t.Errorf("%v must fail", bad)
		}
	}
}

// TestToolSearchCommandGenerate: `gwbench toolsearch generate` writes the
// committed fixture byte for byte.
func TestToolSearchCommandGenerate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	var out, errb bytes.Buffer
	if err := dispatch([]string{"toolsearch", "generate", "--out", p}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(b, toolsearch.Catalog508()) {
		t.Fatalf("generate differs from the committed fixture (%v)", err)
	}
	golden, _ := os.ReadFile(filepath.Join("toolsearch", "testdata", "catalog508.tokens"))
	if !strings.Contains(out.String(), strings.TrimSpace(string(golden))+" schema tokens") {
		t.Fatalf("generate output %q lacks the golden total", out.String())
	}
	if err := dispatch([]string{"toolsearch", "generate", "--tools", "0"}, &out, &errb); err == nil {
		t.Fatal("--tools 0 must fail")
	}
}

// TestToolSearchCommandLive: `gwbench toolsearch live` against a stub; the
// token is read from the named variable and appears in no output.
func TestToolSearchCommandLive(t *testing.T) {
	const token = "cmd-test-bearer-41c9"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&msg)
		if msg.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var result any = map[string]any{}
		if msg.Method == "tools/list" {
			result = map[string]any{"tools": []map[string]string{{"name": "a_get_b", "description": "Get b."}}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
	}))
	defer srv.Close()
	dir := t.TempDir()
	var out bytes.Buffer
	getenv := func(k string) string {
		if k == "GWB_TOKEN" {
			return token
		}
		return ""
	}
	if err := toolSearchLive([]string{"--mcp", "full=" + srv.URL, "--token-env", "GWB_TOKEN", "--out", dir}, &out, getenv, srv.Client()); err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile(filepath.Join(dir, "live.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{out.Bytes(), js} {
		if bytes.Contains(b, []byte(token)) {
			t.Fatal("the token reached the output")
		}
	}
	if !strings.Contains(out.String(), "full") || !strings.Contains(string(js), `"tools_listed": 1`) {
		t.Fatalf("live output:\n%s\n%s", out.String(), js)
	}
	for _, args := range [][]string{
		{"--mcp", "ftp://x", "--token-env", "GWB_TOKEN"},
		{"--mcp", srv.URL, "--token-env", "UNSET"},
		{"--mcp", srv.URL},
	} {
		if err := toolSearchLive(args, &out, getenv, srv.Client()); err == nil {
			t.Errorf("%v must fail", args)
		}
	}
}
