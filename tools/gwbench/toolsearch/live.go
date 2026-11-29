package toolsearch

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

// DefaultLiveQueries are the search_tools queries Live sends when none are
// given (generic keywords; against a server with other tools the answers
// are simply what that server's index returns).
var DefaultLiveQueries = []string{"create invoice", "list customers", "search files", "update ticket", "export report"}

// maxLiveBody caps one live response.
const maxLiveBody = 32 << 20

// LiveTarget is one MCP endpoint to measure, in a catalogue mode ("" = infer
// it from tools/list: exactly search_tools + call_tool is search, exactly
// search_tools + execute_code is code, anything else full).
type LiveTarget struct {
	Mode string `json:"mode,omitempty"`
	URL  string `json:"url"`
}

// LiveConfig is one live run. The bearer token is read once through Getenv
// from the variable named TokenEnv and never written anywhere.
type LiveConfig struct {
	Targets  []LiveTarget
	TokenEnv string
	Getenv   func(string) string
	Queries  []string
	K        int
	Client   *http.Client
}

// LiveTargetResult is one endpoint's measurement.
type LiveTargetResult struct {
	URL  string `json:"url"`
	Mode string `json:"mode"`
	// ModeInferred reports that the mode came from tools/list.
	ModeInferred bool `json:"mode_inferred,omitempty"`
	ToolsListed  int  `json:"tools_listed"`
	// ListTokensPerTurn are the schema tokens of tools/list (every turn).
	ListTokensPerTurn int64 `json:"list_tokens_per_turn"`
	// SearchAnswerTokens is the mean search_tools answer text, rounded up
	// (search and code modes).
	SearchAnswerTokens int64 `json:"search_answer_tokens,omitempty"`
	Searches           int   `json:"searches,omitempty"`
	// TokensPerTurn = ListTokensPerTurn + SearchAnswerTokens.
	TokensPerTurn int64 `json:"tokens_per_turn"`
	// ReductionPct is against the run's full-mode target, when one was
	// measured.
	ReductionPct *float64 `json:"reduction_pct,omitempty"`
}

// LiveResult is `gwbench toolsearch live`'s live.json.
type LiveResult struct {
	Test      string             `json:"test"`
	Cell      string             `json:"cell"`
	Label     string             `json:"label"`
	Tokenizer string             `json:"tokenizer"`
	TokenRule string             `json:"token_rule"`
	K         int                `json:"k"`
	Queries   []string           `json:"queries"`
	Targets   []LiveTargetResult `json:"targets"`
	Success   string             `json:"success"`
}

// Live measures each target: initialize, tools/list (every page), and in
// search or code mode one search_tools call per query.
func Live(ctx context.Context, cfg LiveConfig) (LiveResult, error) {
	if cfg.TokenEnv == "" {
		return LiveResult{}, errors.New("toolsearch live: name the bearer token's environment variable (--token-env)")
	}
	getenv := cfg.Getenv
	if getenv == nil {
		return LiveResult{}, errors.New("toolsearch live: no environment reader")
	}
	token := getenv(cfg.TokenEnv)
	if token == "" {
		return LiveResult{}, fmt.Errorf("toolsearch live: environment variable %s is empty", cfg.TokenEnv)
	}
	if len(cfg.Targets) == 0 {
		return LiveResult{}, errors.New("toolsearch live: no --mcp target")
	}
	queries := cfg.Queries
	if len(queries) == 0 {
		queries = DefaultLiveQueries
	}
	k := cfg.K
	if k <= 0 || k > MaxK {
		k = DefaultK
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{}
	}
	// Never follow a redirect: the bearer token goes to the named URL only.
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	out := LiveResult{Test: "T17", Cell: "D3", Label: Label, Tokenizer: TokenizerVersion, TokenRule: TokenRule, K: k, Queries: queries, Success: SuccessNote}
	var fullTokens int64 = -1
	for _, tg := range cfg.Targets {
		r, err := measure(ctx, &noRedirect, tg, token, queries, k)
		if err != nil {
			return LiveResult{}, fmt.Errorf("toolsearch live: %s: %w", tg.URL, err)
		}
		if r.Mode == ModeFull && fullTokens < 0 {
			fullTokens = r.TokensPerTurn
		}
		out.Targets = append(out.Targets, r)
	}
	if fullTokens > 0 {
		for i := range out.Targets {
			if out.Targets[i].Mode != ModeFull {
				p := pct(fullTokens, out.Targets[i].TokensPerTurn)
				out.Targets[i].ReductionPct = &p
			}
		}
	}
	return out, nil
}

// mcpSession is one target's JSON-RPC conversation.
type mcpSession struct {
	client *http.Client
	url    string
	token  string
	sid    string
	pv     string
	nextID int
}

func measure(ctx context.Context, client *http.Client, tg LiveTarget, token string, queries []string, k int) (LiveTargetResult, error) {
	s := &mcpSession{client: client, url: tg.URL, token: token}
	defer s.close(ctx)
	init, err := s.call(ctx, "initialize", map[string]any{
		"protocolVersion": "2025-06-18",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "gwbench-toolsearch", "version": "1"},
	})
	if err != nil {
		return LiveTargetResult{}, fmt.Errorf("initialize: %w", err)
	}
	var ir struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(init, &ir)
	s.pv = ir.ProtocolVersion
	if err := s.notify(ctx, "notifications/initialized"); err != nil {
		return LiveTargetResult{}, fmt.Errorf("notifications/initialized: %w", err)
	}
	var tools []json.RawMessage
	cursor := ""
	for page := 0; ; page++ {
		if page > 1000 {
			return LiveTargetResult{}, errors.New("tools/list: more than 1000 pages")
		}
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		res, err := s.call(ctx, "tools/list", params)
		if err != nil {
			return LiveTargetResult{}, fmt.Errorf("tools/list: %w", err)
		}
		var lr struct {
			Tools      []json.RawMessage `json:"tools"`
			NextCursor string            `json:"nextCursor"`
		}
		if err := json.Unmarshal(res, &lr); err != nil {
			return LiveTargetResult{}, fmt.Errorf("tools/list: %w", err)
		}
		tools = append(tools, lr.Tools...)
		if lr.NextCursor == "" {
			break
		}
		cursor = lr.NextCursor
	}
	arr, err := json.Marshal(tools)
	if err != nil {
		return LiveTargetResult{}, err
	}
	listTokens, err := CatalogTokensJSON(arr)
	if err != nil {
		return LiveTargetResult{}, err
	}
	ds, err := ParseDescriptors(arr)
	if err != nil {
		return LiveTargetResult{}, err
	}
	r := LiveTargetResult{URL: tg.URL, Mode: tg.Mode, ToolsListed: len(ds), ListTokensPerTurn: listTokens}
	if r.Mode == "" {
		r.Mode, r.ModeInferred = inferMode(ds), true
	}
	r.TokensPerTurn = listTokens
	if r.Mode == ModeFull {
		return r, nil
	}
	var answers int64
	for _, q := range queries {
		res, err := s.call(ctx, "tools/call", map[string]any{"name": ToolSearchTools, "arguments": map[string]any{"query": q, "k": k}})
		if err != nil {
			return LiveTargetResult{}, fmt.Errorf("search_tools: %w", err)
		}
		var cr struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		}
		if err := json.Unmarshal(res, &cr); err != nil {
			return LiveTargetResult{}, fmt.Errorf("search_tools: %w", err)
		}
		if cr.IsError {
			return LiveTargetResult{}, errors.New("search_tools answered a tool error (is the vserver in search or code mode, and is the principal granted the catalogue?)")
		}
		var text strings.Builder
		for _, c := range cr.Content {
			if c.Type == "text" {
				text.WriteString(c.Text)
			}
		}
		answers += Tokens([]byte(text.String()))
		r.Searches++
	}
	if r.Searches > 0 {
		r.SearchAnswerTokens = (answers + int64(r.Searches) - 1) / int64(r.Searches)
	}
	r.TokensPerTurn = listTokens + r.SearchAnswerTokens
	return r, nil
}

// inferMode reads the catalogue mode off a tools/list (the mode table).
func inferMode(ds []Descriptor) string {
	var names []string
	for _, d := range ds {
		names = append(names, d.Name)
	}
	sort.Strings(names)
	for _, mode := range []string{ModeSearch, ModeCode} {
		want := append([]string{}, modeVirtual[mode]...)
		sort.Strings(want)
		if strings.Join(names, "\x00") == strings.Join(want, "\x00") {
			return mode
		}
	}
	return ModeFull
}

// rpcResponse is one JSON-RPC response.
type rpcResponse struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (s *mcpSession) post(ctx context.Context, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+s.token)
	if s.sid != "" {
		req.Header.Set("Mcp-Session-Id", s.sid)
	}
	if s.pv != "" {
		req.Header.Set("Mcp-Protocol-Version", s.pv)
	}
	return s.client.Do(req)
}

// call sends one request and returns its result (a JSON-RPC error is an
// error; its message is printed, never a header or the token).
func (s *mcpSession) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	s.nextID++
	id := s.nextID
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	resp, err := s.post(ctx, body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxLiveBody))
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" && method == "initialize" {
		s.sid = sid
	}
	rr, err := readResponse(resp, id)
	if err != nil {
		return nil, err
	}
	if rr.Error != nil {
		return nil, fmt.Errorf("JSON-RPC error %d: %s", rr.Error.Code, rr.Error.Message)
	}
	return rr.Result, nil
}

func (s *mcpSession) notify(ctx context.Context, method string) error {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	if err != nil {
		return err
	}
	resp, err := s.post(ctx, body)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxLiveBody))
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// close ends the session (best effort).
func (s *mcpSession) close(ctx context.Context) {
	if s.sid == "" {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, s.url, nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Mcp-Session-Id", s.sid)
	if resp, err := s.client.Do(req); err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		_ = resp.Body.Close()
	}
}

// readResponse reads a JSON or an SSE answer and returns the response with
// the given id.
func readResponse(resp *http.Response, id int) (rpcResponse, error) {
	body := io.LimitReader(resp.Body, maxLiveBody)
	want := fmt.Sprint(id)
	if !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		var rr rpcResponse
		if err := json.NewDecoder(body).Decode(&rr); err != nil {
			return rpcResponse{}, fmt.Errorf("response: %w", err)
		}
		return rr, nil
	}
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 64<<10), maxLiveBody)
	var data strings.Builder
	dispatch := func() (rpcResponse, bool) {
		defer data.Reset()
		if data.Len() == 0 {
			return rpcResponse{}, false
		}
		var rr rpcResponse
		if json.Unmarshal([]byte(data.String()), &rr) != nil || string(bytes.TrimSpace(rr.ID)) != want {
			return rpcResponse{}, false
		}
		return rr, rr.Result != nil || rr.Error != nil
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if rr, ok := dispatch(); ok {
				return rr, nil
			}
			continue
		}
		if v, ok := strings.CutPrefix(line, "data:"); ok {
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(v, " "))
		}
	}
	if err := sc.Err(); err != nil {
		return rpcResponse{}, fmt.Errorf("event stream: %w", err)
	}
	if rr, ok := dispatch(); ok {
		return rr, nil
	}
	return rpcResponse{}, errors.New("event stream ended without the response")
}

// WriteLiveTable prints a live result (the token is never part of it).
func WriteLiveTable(w io.Writer, r LiveResult) {
	fmt.Fprintf(w, "T17 / cell D3 live: MCP schema tokens per turn against a running MCP policy front\n")
	fmt.Fprintf(w, "label: %s\nqueries: %s (k=%d)\nrule: %s\n\n", r.Label, strings.Join(r.Queries, "; "), r.K, r.TokenRule)
	fmt.Fprintf(w, "%-7s %6s %10s %8s %10s %9s  %s\n", "mode", "tools", "list/turn", "answer", "turn", "reduction", "url")
	for _, t := range r.Targets {
		red := "-"
		if t.ReductionPct != nil {
			red = fmt.Sprintf("%.1f%%", *t.ReductionPct)
		}
		mode := t.Mode
		if t.ModeInferred {
			mode += "*"
		}
		fmt.Fprintf(w, "%-7s %6d %10d %8d %10d %9s  %s\n", mode, t.ToolsListed, t.ListTokensPerTurn, t.SearchAnswerTokens, t.TokensPerTurn, red, t.URL)
	}
	fmt.Fprintf(w, "\n(* = mode inferred from tools/list)\nsuccess: %s\n", r.Success)
}
