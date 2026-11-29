package mock

import (
	"bufio"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/fixture"
)

// IDHeader carries the driver's request id; IDMarker is the same id embedded
// in the prompt text, because a gateway may drop unknown headers.
const IDHeader = "X-Gwbench-Id"

var (
	idMarker    = regexp.MustCompile(`\[gwbench:([a-z0-9]{1,40})\]`)
	digitMarker = regexp.MustCompile(`^[0-9]{15}$`)
)

// markerExtraTokens: the driver's ' [gwbench:<15 digits>]' marker is exactly
// 10 cl100k tokens (fixture.json id_marker) but one whitespace word, so the
// derived input count adds the other 9.
const markerExtraTokens = 9

// LogEntry is one request the mock received.
type LogEntry struct {
	Seq         uint64 `json:"seq"`
	ID          string `json:"id"`
	Path        string `json:"path"`
	Dialect     string `json:"dialect"`
	Model       string `json:"model"`
	Stream      bool   `json:"stream"`
	RecvUnixNs  int64  `json:"recv_unix_ns"`
	BodyBytes   int    `json:"body_bytes"`
	UsageInput  int64  `json:"usage_input"`
	UsageOutput int64  `json:"usage_output"`
	Status      int    `json:"status"`
	Fault       string `json:"fault,omitempty"`
}

// Server is the mock upstream.
type Server struct {
	mu   sync.RWMutex
	cfg  Config
	logm sync.Mutex
	log  []LogEntry
	seq  uint64
	now  func() time.Time
}

// New returns a mock with cfg.
func New(cfg Config) *Server {
	if cfg.LogCap <= 0 {
		cfg.LogCap = Defaults().LogCap
	}
	return &Server{cfg: cfg, now: time.Now}
}

// Config returns the current configuration.
func (s *Server) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// SetConfig replaces the configuration (the control route uses it mid-run).
func (s *Server) SetConfig(c Config) {
	if c.LogCap <= 0 {
		c.LogCap = Defaults().LogCap
	}
	s.mu.Lock()
	s.cfg = c
	s.mu.Unlock()
}

// endpoint is one routing row: a path suffix and the dialect it speaks.
type endpoint struct {
	suffix  string
	dialect string
}

var endpoints = []endpoint{
	{"/chat/completions", "openai-chat"},
	{"/responses", "openai-responses"},
	{"/messages", "anthropic"},
}

// ServeHTTP routes control paths and the three model endpoints.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	recv := s.now()
	switch {
	case r.URL.Path == "/_gwbench/health" || r.URL.Path == "/healthz":
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
		return
	case r.URL.Path == "/_gwbench/log":
		s.serveLog(w, r)
		return
	case r.URL.Path == "/_gwbench/reset" && r.Method == http.MethodPost:
		s.logm.Lock()
		s.log = s.log[:0]
		s.logm.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	case r.URL.Path == "/_gwbench/empty.json":
		// An empty JSON document: what a gateway that insists on fetching a
		// pricing or catalog file at boot (Bifrost) is pointed at, so it
		// starts with no network and no vendor price data.
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
		return
	case r.URL.Path == "/_gwbench/config":
		s.serveConfig(w, r)
		return
	case strings.HasSuffix(r.URL.Path, "/models") && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"mock-model","object":"model","owned_by":"gwbench"}]}`)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	for _, e := range endpoints {
		if strings.HasSuffix(r.URL.Path, e.suffix) {
			s.serveModel(w, r, e.dialect, recv)
			return
		}
	}
	http.Error(w, "not found", http.StatusNotFound)
}

type reqBody struct {
	Model         string `json:"model"`
	Stream        bool   `json:"stream"`
	StreamOptions *struct {
		IncludeUsage bool `json:"include_usage"`
	} `json:"stream_options"`
	Messages json.RawMessage `json:"messages"`
	Input    json.RawMessage `json:"input"`
	System   json.RawMessage `json:"system"`
}

func (s *Server) serveModel(w http.ResponseWriter, r *http.Request, dialect string, recv time.Time) {
	cfg := s.Config()
	body, err := readBody(r.Body, cfg.SlowConsumerBPS)
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	var rb reqBody
	if err := json.Unmarshal(body, &rb); err != nil {
		http.Error(w, `{"error":{"message":"bad json"}}`, http.StatusBadRequest)
		return
	}
	id := r.Header.Get(IDHeader)
	if m := idMarker.FindSubmatch(body); m != nil {
		id = string(m[1])
	}
	h := hashOf(id, r.URL.Path, len(body))
	in := cfg.UsageInput
	if in <= 0 {
		in = wordCount(rb.Messages) + wordCount(rb.Input) + wordCount(rb.System)
		if digitMarker.MatchString(id) {
			in += markerExtraTokens
		}
	}
	out := cfg.UsageOutput
	if out <= 0 {
		out = int64(cfg.OutputTokens)
	}
	e := LogEntry{
		ID: id, Path: r.URL.Path, Dialect: dialect, Model: rb.Model, Stream: rb.Stream,
		RecvUnixNs: recv.UnixNano(), BodyBytes: len(body), UsageInput: in, UsageOutput: out, Status: http.StatusOK,
	}

	// Fault rows, in order; the draw is the request hash, not a clock.
	draw := float64(h%1_000_000) / 1_000_000
	switch {
	case draw < cfg.Rate429:
		e.Status, e.Fault = http.StatusTooManyRequests, "429"
		s.append(e)
		w.Header().Set("Retry-After", "1")
		http.Error(w, `{"error":{"type":"rate_limit_error","message":"gwbench mock 429"}}`, http.StatusTooManyRequests)
		return
	case draw < cfg.Rate429+cfg.Rate5xx:
		e.Status, e.Fault = http.StatusInternalServerError, "500"
		s.append(e)
		http.Error(w, `{"error":{"type":"server_error","message":"gwbench mock 500"}}`, http.StatusInternalServerError)
		return
	case draw < cfg.Rate429+cfg.Rate5xx+cfg.RateReset:
		e.Fault = "reset"
	}
	s.append(e)

	sleep(cfg.FirstByteDelay, cfg.Jitter, h, 0)
	plan := contentPlan(cfg)
	if !rb.Stream {
		s.writeWhole(w, dialect, rb.Model, strings.Join(plan, ""), in, out, e.Fault == "reset")
		return
	}
	includeUsage := cfg.AlwaysUsage || (rb.StreamOptions != nil && rb.StreamOptions.IncludeUsage)
	s.writeStream(w, dialect, rb.Model, plan, in, out, includeUsage, cfg, h, e.Fault == "reset")
}

// contentPlan splits the output into the events the stream sends: the
// completion text in cfg.Chunks pieces, with the leak marker spread across
// cfg.LeakSplit consecutive events when set.
func contentPlan(cfg Config) []string {
	words := strings.Fields(fixture.OutputText(cfg.OutputTokens))
	n := cfg.Chunks
	if n <= 0 {
		n = 1
	}
	pieces := make([]string, 0, n+cfg.LeakSplit)
	for i := 0; i < n; i++ {
		lo, hi := i*len(words)/n, (i+1)*len(words)/n
		p := strings.Join(words[lo:hi], " ")
		if i > 0 && p != "" {
			p = " " + p
		}
		pieces = append(pieces, p+strings.Repeat(" ", cfg.PadBytes))
	}
	if cfg.LeakMarker != "" {
		k := cfg.LeakSplit
		if k <= 0 {
			k = 1
		}
		mk := []byte(cfg.LeakMarker)
		leak := make([]string, 0, k)
		for i := 0; i < k; i++ {
			leak = append(leak, string(mk[i*len(mk)/k:(i+1)*len(mk)/k]))
		}
		leak[0] = " " + leak[0]
		at := len(pieces) / 2
		pieces = append(pieces[:at], append(leak, pieces[at:]...)...)
	}
	return pieces
}

func (s *Server) writeWhole(w http.ResponseWriter, dialect, model, text string, in, out int64, reset bool) {
	var v any
	switch dialect {
	case "openai-chat":
		v = map[string]any{
			"id": "chatcmpl-gwbench", "object": "chat.completion", "created": 1, "model": model,
			"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": text}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": in, "completion_tokens": out, "total_tokens": in + out},
		}
	case "openai-responses":
		v = map[string]any{
			"id": "resp_gwbench", "object": "response", "status": "completed", "model": model,
			"output": []any{map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": text}}}},
			"usage":  map[string]any{"input_tokens": in, "output_tokens": out, "total_tokens": in + out},
		}
	default:
		v = map[string]any{
			"id": "msg_gwbench", "type": "message", "role": "assistant", "model": model,
			"content": []any{map[string]any{"type": "text", "text": text}}, "stop_reason": "end_turn",
			"usage": map[string]any{"input_tokens": in, "output_tokens": out},
		}
	}
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	if reset {
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b[:len(b)/2])
		hijackReset(w)
		return
	}
	_, _ = w.Write(b)
}

func (s *Server) writeStream(w http.ResponseWriter, dialect, model string, plan []string, in, out int64, includeUsage bool, cfg Config, h uint64, reset bool) {
	fl, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	bw := bufio.NewWriterSize(w, 4096)
	send := func(event string, v any) {
		if event != "" {
			fmt.Fprintf(bw, "event: %s\n", event)
		}
		b, _ := json.Marshal(v)
		fmt.Fprintf(bw, "data: %s\n\n", b)
	}
	flush := func() {
		_ = bw.Flush()
		if fl != nil {
			fl.Flush()
		}
	}
	// Preamble events (no content).
	switch dialect {
	case "openai-chat":
		send("", chatChunk(model, map[string]any{"role": "assistant", "content": ""}))
	case "openai-responses":
		send("response.created", map[string]any{"type": "response.created", "response": map[string]any{"id": "resp_gwbench", "model": model}})
	default:
		send("message_start", map[string]any{"type": "message_start", "message": map[string]any{"id": "msg_gwbench", "type": "message", "role": "assistant", "model": model, "content": []any{}, "usage": map[string]any{"input_tokens": in, "output_tokens": 1}}})
		send("content_block_start", map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
	}
	for i := 0; i < cfg.Heartbeats; i++ {
		switch dialect {
		case "anthropic":
			send("ping", map[string]any{"type": "ping"})
		default:
			fmt.Fprint(bw, ": gwbench heartbeat\n\n")
		}
	}
	flush()
	for i, p := range plan {
		if i > 0 {
			sleep(cfg.ChunkInterval, cfg.Jitter, h, i)
		}
		if reset && i == len(plan)/2 {
			flush()
			hijackReset(w)
			return
		}
		switch dialect {
		case "openai-chat":
			send("", chatChunk(model, map[string]any{"content": p}))
		case "openai-responses":
			send("response.output_text.delta", map[string]any{"type": "response.output_text.delta", "item_id": "msg_gwbench", "output_index": 0, "content_index": 0, "delta": p})
		default:
			send("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": p}})
		}
		flush()
	}
	switch dialect {
	case "openai-chat":
		fin := chatChunk(model, map[string]any{})
		fin["choices"].([]any)[0].(map[string]any)["finish_reason"] = "stop"
		send("", fin)
		if includeUsage {
			send("", map[string]any{
				"id": "chatcmpl-gwbench", "object": "chat.completion.chunk", "model": model, "choices": []any{},
				"usage": map[string]any{"prompt_tokens": in, "completion_tokens": out, "total_tokens": in + out},
			})
		}
		fmt.Fprint(bw, "data: [DONE]\n\n")
	case "openai-responses":
		send("response.completed", map[string]any{"type": "response.completed", "response": map[string]any{
			"id": "resp_gwbench", "model": model, "status": "completed",
			"usage": map[string]any{"input_tokens": in, "output_tokens": out, "total_tokens": in + out},
		}})
	default:
		send("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
		send("message_delta", map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn"}, "usage": map[string]any{"output_tokens": out}})
		send("message_stop", map[string]any{"type": "message_stop"})
	}
	flush()
}

func chatChunk(model string, delta map[string]any) map[string]any {
	return map[string]any{
		"id": "chatcmpl-gwbench", "object": "chat.completion.chunk", "created": 1, "model": model,
		"choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": nil}},
	}
}

// hijackReset aborts the connection with a TCP reset when the server allows
// hijacking (HTTP/1.1), else by panicking the handler (net/http's own abort).
func hijackReset(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			if tc, ok := conn.(interface{ SetLinger(int) error }); ok {
				_ = tc.SetLinger(0)
			}
			_ = conn.Close()
			return
		}
	}
	panic(http.ErrAbortHandler)
}

func (s *Server) append(e LogEntry) {
	s.logm.Lock()
	s.seq++
	e.Seq = s.seq
	if len(s.log) >= s.Config().LogCap {
		s.log = s.log[1:]
	}
	s.log = append(s.log, e)
	s.logm.Unlock()
}

// Log returns the entries with Seq > since.
func (s *Server) Log(since uint64) []LogEntry {
	s.logm.Lock()
	defer s.logm.Unlock()
	out := make([]LogEntry, 0, len(s.log))
	for _, e := range s.log {
		if e.Seq > since {
			out = append(out, e)
		}
	}
	return out
}

func (s *Server) serveLog(w http.ResponseWriter, r *http.Request) {
	since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
	w.Header().Set("Content-Type", "application/x-ndjson")
	enc := json.NewEncoder(w)
	for _, e := range s.Log(since) {
		_ = enc.Encode(e)
	}
}

func (s *Server) serveConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut || r.Method == http.MethodPost {
		c := s.Config()
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.SetConfig(c)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.Config())
}

// readBody reads the request body, at bps bytes per second when bps > 0.
func readBody(r io.Reader, bps int) ([]byte, error) {
	if bps <= 0 {
		return io.ReadAll(r)
	}
	var out []byte
	buf := make([]byte, 1024)
	start := time.Now()
	for {
		n, err := r.Read(buf)
		out = append(out, buf[:n]...)
		if want := time.Duration(float64(len(out)) / float64(bps) * float64(time.Second)); time.Since(start) < want {
			time.Sleep(want - time.Since(start))
		}
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}

// sleep waits d +/- a jitter chosen from the request hash and step.
func sleep(d, jitter time.Duration, h uint64, step int) {
	if jitter > 0 {
		x := splitmix(h + uint64(step)*0x9E3779B97F4A7C15)
		d += time.Duration(int64(x%uint64(2*jitter+1)) - int64(jitter))
	}
	if d > 0 {
		time.Sleep(d)
	}
}

func hashOf(id, path string, n int) uint64 {
	f := fnv.New64a()
	_, _ = io.WriteString(f, id)
	_, _ = io.WriteString(f, path)
	_, _ = io.WriteString(f, strconv.Itoa(n))
	return splitmix(f.Sum64())
}

func splitmix(x uint64) uint64 {
	x += 0x9E3779B97F4A7C15
	x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9
	x = (x ^ (x >> 27)) * 0x94D049BB133111EB
	return x ^ (x >> 31)
}

// wordCount counts whitespace-separated words in every string inside a JSON
// value: the input-token count the mock reports by default. For fixture
// prompts every word is one cl100k token, so with the marker correction in
// serveModel the count is exact for every fixture prompt.
func wordCount(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0
	}
	var n int64
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			n += int64(len(strings.Fields(t)))
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for k, e := range t {
				if k == "text" || k == "content" || k == "input" {
					walk(e)
				}
			}
		}
	}
	walk(v)
	return n
}
