//go:build !sbo_omit_processobs && !sbo_omit_codeintel && !sbo_omit_archive && !sbo_omit_terminals && !sbo_omit_security && !sbo_omit_security_trust

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/codeintel/index"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestCLITwinCodeQueryRoutes walks the `codeintel` read routes over a small
// indexed project: each answer, the path checks, and the refusals.
func TestCLITwinCodeQueryRoutes(t *testing.T) {
	requireComponents(t, "codeintel")
	cfgPath := newTagCLIFixture(t)
	database := fixtureDB(t, cfgPath)
	st := store.New(database)

	root := t.TempDir()
	for name, src := range map[string]string{
		"a.go": "package p\n\nfunc Helper() string { return \"x\" }\n\nfunc Dup(x int) int { return x }\n\nfunc unusedThing() { _ = 1 }\n",
		"b.go": "package p\n\nfunc Run() {\n\t_ = Helper()\n\t_ = Helper()\n}\n\nfunc Dup(x int) int { return x }\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ix := index.New(index.Options{Store: st, Registry: index.DefaultRegistry()})
	if _, err := ix.IndexProject(context.Background(), root, true); err != nil {
		t.Fatalf("IndexProject: %v", err)
	}
	aGo := filepath.Join(root, "a.go")
	other := t.TempDir()

	mux := http.NewServeMux()
	for _, rt := range codeQueryCLITwinRoutes(cliTwinEnv{ConfigPath: cfgPath, DB: database}) {
		mux.HandleFunc(rt.Pattern, rt.Handler)
	}
	get := func(path string, params url.Values) (int, string) {
		req := httptest.NewRequest(http.MethodGet, path+"?"+params.Encode(), nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		return rr.Code, rr.Body.String()
	}

	for _, tc := range []struct {
		name, path string
		params     url.Values
		status     int
		want       []string
	}{
		{"surfaces", "/api/codeintel/surfaces", nil, 200, []string{`"name":"search"`, `"name":"query"`}},
		{"search", "/api/codeintel/search", url.Values{"q": {"helper"}, "path": {root}}, 200, []string{`"Name":"Helper"`}},
		{"search all projects", "/api/codeintel/search", url.Values{"q": {"helper"}, "all": {"1"}}, 200, []string{`"Name":"Helper"`, `"project":""`}},
		{"search no q", "/api/codeintel/search", url.Values{"path": {root}}, 400, []string{"q is required"}},
		{"search relative path", "/api/codeintel/search", url.Values{"q": {"x"}, "path": {"rel"}}, 400, []string{"absolute"}},
		{"search not indexed", "/api/codeintel/search", url.Values{"q": {"x"}, "path": {other}}, 404, []string{"not an indexed project"}},
		{"search bad limit", "/api/codeintel/search", url.Values{"q": {"x"}, "path": {root}, "limit": {"0"}}, 400, []string{"limit"}},
		{"similar", "/api/codeintel/similar", url.Values{"file": {aGo}, "symbol": {"Dup"}}, 200, []string{`"found":true`, `"results":[`}},
		{"related", "/api/codeintel/related", url.Values{"file": {aGo}, "symbol": {"Helper"}}, 200, []string{`"found":true`}},
		{"related unknown symbol", "/api/codeintel/related", url.Values{"file": {aGo}, "symbol": {"Nope"}}, 200, []string{`"found":false`, `"results":[]`}},
		{"related file outside", "/api/codeintel/related", url.Values{"file": {filepath.Join(other, "x.go")}, "symbol": {"Dup"}}, 404, []string{"not inside an indexed project"}},
		{"related no symbol", "/api/codeintel/related", url.Values{"file": {aGo}}, 400, nil},
		{"architecture", "/api/codeintel/architecture", url.Values{"path": {root}}, 200, []string{`"TotalNodes":`, `"Dirs":[`}},
		{"architecture missing path", "/api/codeintel/architecture", nil, 400, nil},
		{"deadcode", "/api/codeintel/deadcode", url.Values{"path": {root}}, 200, []string{`"Name":"unusedThing"`}},
		{"impact", "/api/codeintel/impact", url.Values{"path": {root}, "symbol": {"Helper"}}, 200, []string{`"Name":"Run"`, `"symbols":["Helper"]`}},
		{"impact no symbol", "/api/codeintel/impact", url.Values{"path": {root}}, 400, nil},
		{"query", "/api/codeintel/query", url.Values{"path": {root}, "cypher": {`MATCH (a)-[:CALLS]->(b) WHERE a.name = "Run" RETURN b.name LIMIT 5`}}, 200, []string{`"columns":["b.name"]`, `"Helper"`}},
		{"query bad cypher", "/api/codeintel/query", url.Values{"path": {root}, "cypher": {"DROP everything"}}, 400, nil},
		{"explain", "/api/codeintel/explain", url.Values{"file": {aGo}}, 200, []string{`"supported":true`, `"language":"go"`, `"name":"Helper"`}},
		{"explain outside", "/api/codeintel/explain", url.Values{"file": {"/etc/passwd"}}, 404, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := get(tc.path, tc.params)
			if code != tc.status {
				t.Fatalf("status %d, want %d: %s", code, tc.status, body)
			}
			for _, w := range tc.want {
				if !strings.Contains(body, w) {
					t.Errorf("body lacks %q: %s", w, body)
				}
			}
		})
	}

	// The route and the verb read the same thing: explain's symbols match.
	_, body := get("/api/codeintel/explain", url.Values{"file": {aGo}})
	var rep codeIntelExplainReport
	if err := json.Unmarshal([]byte(body), &rep); err != nil {
		t.Fatal(err)
	}
	out, err := runCLITwinVerb(t, cfgPath, "codeintel", "explain", aGo)
	if err != nil {
		t.Fatalf("verb: %v\n%s", err, out)
	}
	for _, s := range rep.Symbols {
		if !strings.Contains(out, s.Name) || !strings.Contains(out, s.Lines) {
			t.Errorf("verb output lacks %s %s:\n%s", s.Name, s.Lines, out)
		}
	}
	if len(rep.Symbols) == 0 {
		t.Error("explain found no symbols")
	}
}
