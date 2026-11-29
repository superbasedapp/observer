package toolsearch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const stubToken = "stub-bearer-value-7f3a"

// mcpStub is an httptest MCP endpoint per catalogue mode: /full lists the
// first 30 fixture tools over two pages, /search and /code list the virtual
// tools and answer search_tools from the reimplemented index, /sse answers
// like /search but as an event stream, /redirect redirects.
type mcpStub struct {
	t       *testing.T
	members []json.RawMessage
	ix      *Index
	vis     map[string]bool
	mu      sync.Mutex
	deletes int
	noSid   int // requests after initialize that lacked the session id
}

func newMCPStub(t *testing.T) *mcpStub {
	var elems []json.RawMessage
	if err := json.Unmarshal(Catalog508(), &elems); err != nil {
		t.Fatal(err)
	}
	ds, err := ParseDescriptors(Catalog508())
	if err != nil {
		t.Fatal(err)
	}
	s := &mcpStub{t: t, members: elems[:30], ix: NewIndex(ds[:30]), vis: map[string]bool{}}
	for _, d := range ds[:30] {
		s.vis[d.Name] = true
	}
	return s
}

func (s *mcpStub) virtual(names ...string) []json.RawMessage {
	var elems []json.RawMessage
	_ = json.Unmarshal(virtualToolsJSON, &elems)
	var out []json.RawMessage
	for _, e := range elems {
		var d Descriptor
		_ = json.Unmarshal(e, &d)
		for _, n := range names {
			if d.Name == n {
				out = append(out, e)
			}
		}
	}
	return out
}

func (s *mcpStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+stubToken {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.URL.Path == "/redirect" {
		http.Redirect(w, r, "/full", http.StatusTemporaryRedirect)
		return
	}
	if r.Method == http.MethodDelete {
		s.mu.Lock()
		s.deletes++
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Cursor    string          `json:"cursor"`
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		} `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	if msg.Method != "initialize" && r.Header.Get("Mcp-Session-Id") != "sess-"+r.URL.Path {
		s.mu.Lock()
		s.noSid++
		s.mu.Unlock()
	}
	var result any
	switch msg.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "sess-"+r.URL.Path)
		result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]string{"name": "stub", "version": "0"}}
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		return
	case "tools/list":
		switch r.URL.Path {
		case "/full":
			if msg.Params.Cursor == "" {
				result = map[string]any{"tools": s.members[:12], "nextCursor": "p2"}
			} else {
				result = map[string]any{"tools": s.members[12:]}
			}
		case "/search", "/sse":
			result = map[string]any{"tools": s.virtual(ToolSearchTools, ToolCallTool)}
		case "/code":
			result = map[string]any{"tools": s.virtual(ToolSearchTools, ToolExecuteCode)}
		}
	case "tools/call":
		var args struct {
			Query string `json:"query"`
			K     int    `json:"k"`
		}
		_ = json.Unmarshal(msg.Params.Arguments, &args)
		if msg.Params.Name != ToolSearchTools || r.URL.Path == "/full" {
			result = map[string]any{"content": []map[string]string{{"type": "text", "text": "unknown tool"}}, "isError": true}
			break
		}
		text := string(ResultJSON(s.ix.Search(args.Query, args.K, s.vis), ""))
		result = map[string]any{"content": []map[string]string{{"type": "text", "text": text}}}
	default:
		result = nil
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
	if r.URL.Path == "/sse" {
		w.Header().Set("Content-Type", "text/event-stream")
		// a stray event first, then the answer split over two data lines.
		fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
		// split at a token boundary (SSE joins data lines with a newline).
		half := bytes.Index(body, []byte(`"jsonrpc"`))
		fmt.Fprintf(w, "event: message\ndata: %s\ndata: %s\n\n", body[:half], body[half:])
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// TestToolSearchLiveAgainstStub: tools/list in each mode (explicit and
// inferred), search_tools answers over JSON and SSE, the reduction against
// the full target, session handling, and the token never in the output.
func TestToolSearchLiveAgainstStub(t *testing.T) {
	stub := newMCPStub(t)
	srv := httptest.NewServer(stub)
	defer srv.Close()
	env := map[string]string{"SBO_STUB_TOKEN": stubToken}
	queries := []string{"create invoice", "list orders", "archive ticket"}
	res, err := Live(context.Background(), LiveConfig{
		Targets: []LiveTarget{
			{Mode: ModeFull, URL: srv.URL + "/full"},
			{URL: srv.URL + "/search"},
			{URL: srv.URL + "/code"},
			{Mode: ModeSearch, URL: srv.URL + "/sse"},
		},
		TokenEnv: "SBO_STUB_TOKEN", Getenv: func(k string) string { return env[k] },
		Queries: queries, K: 5, Client: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	arr, _ := json.Marshal(stub.members)
	wantFull, _ := CatalogTokensJSON(arr)
	vd, _ := VirtualDescriptors()
	vtok := func(n string) int64 { x, _ := DescriptorTokens(vd[n]); return x }
	var answers int64
	for _, q := range queries {
		answers += Tokens(ResultJSON(stub.ix.Search(q, 5, stub.vis), ""))
	}
	wantAnswer := (answers + int64(len(queries)) - 1) / int64(len(queries))
	for _, tc := range []struct {
		i        int
		mode     string
		inferred bool
		listed   int
		list     int64
		answer   int64
	}{
		{0, ModeFull, false, 30, wantFull, 0},
		{1, ModeSearch, true, 2, vtok(ToolSearchTools) + vtok(ToolCallTool), wantAnswer},
		{2, ModeCode, true, 2, vtok(ToolSearchTools) + vtok(ToolExecuteCode), wantAnswer},
		{3, ModeSearch, false, 2, vtok(ToolSearchTools) + vtok(ToolCallTool), wantAnswer},
	} {
		got := res.Targets[tc.i]
		if got.Mode != tc.mode || got.ModeInferred != tc.inferred || got.ToolsListed != tc.listed || got.ListTokensPerTurn != tc.list || got.SearchAnswerTokens != tc.answer || got.TokensPerTurn != tc.list+tc.answer {
			t.Errorf("target %d: %+v, want mode %s inferred %v listed %d list %d answer %d", tc.i, got, tc.mode, tc.inferred, tc.listed, tc.list, tc.answer)
		}
		if tc.mode != ModeFull {
			if got.ReductionPct == nil || *got.ReductionPct != pct(wantFull, got.TokensPerTurn) {
				t.Errorf("target %d: reduction %v", tc.i, got.ReductionPct)
			}
			if got.Searches != len(queries) {
				t.Errorf("target %d: %d searches", tc.i, got.Searches)
			}
		}
	}
	if stub.noSid != 0 || stub.deletes != 4 {
		t.Errorf("session handling: %d requests without the session id, %d deletes", stub.noSid, stub.deletes)
	}
	var table bytes.Buffer
	WriteLiveTable(&table, res)
	js, _ := MarshalIndent(res)
	for _, out := range [][]byte{table.Bytes(), js} {
		if bytes.Contains(out, []byte(stubToken)) {
			t.Fatal("the bearer token reached the output")
		}
		if !bytes.Contains(out, []byte(Label)) {
			t.Fatal("the output lacks the label")
		}
	}
}

// TestToolSearchLiveRefusals: one row per refusal; none prints the token.
func TestToolSearchLiveRefusals(t *testing.T) {
	stub := newMCPStub(t)
	srv := httptest.NewServer(stub)
	defer srv.Close()
	good := func(k string) string { return map[string]string{"T": stubToken, "WRONG": "nope"}[k] }
	for _, tc := range []struct {
		name string
		cfg  LiveConfig
		want string
	}{
		{"no_token_env", LiveConfig{Targets: []LiveTarget{{URL: srv.URL + "/full"}}, Getenv: good}, "--token-env"},
		{"empty_token", LiveConfig{Targets: []LiveTarget{{URL: srv.URL + "/full"}}, TokenEnv: "UNSET", Getenv: good}, "UNSET is empty"},
		{"no_target", LiveConfig{TokenEnv: "T", Getenv: good}, "no --mcp target"},
		{"unauthorized", LiveConfig{Targets: []LiveTarget{{URL: srv.URL + "/full"}}, TokenEnv: "WRONG", Getenv: good}, "HTTP 401"},
		{"redirect_not_followed", LiveConfig{Targets: []LiveTarget{{URL: srv.URL + "/redirect"}}, TokenEnv: "T", Getenv: good}, "HTTP 307"},
		{"search_on_full_is_a_tool_error", LiveConfig{Targets: []LiveTarget{{Mode: ModeSearch, URL: srv.URL + "/full"}}, TokenEnv: "T", Getenv: good}, "tool error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.Client = srv.Client()
			_, err := Live(context.Background(), tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), stubToken) {
				t.Fatal("the token reached an error")
			}
		})
	}
}

// TestReadResponseSSE: the event-stream reader skips other events and joins
// multi-line data.
func TestReadResponseSSE(t *testing.T) {
	body := "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n" +
		"data: {\"jsonrpc\":\"2.0\",\n" +
		"data: \"id\":8,\"result\":{\"ok\":true}}\n\n"
	resp := &http.Response{Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(body))}
	rr, err := readResponse(resp, 8)
	if err != nil || string(rr.Result) != `{"ok":true}` {
		t.Fatalf("%s %v", rr.Result, err)
	}
	resp = &http.Response{Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(body))}
	if _, err := readResponse(resp, 9); err == nil {
		t.Fatal("a missing id must fail")
	}
}
