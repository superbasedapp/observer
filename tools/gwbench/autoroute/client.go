package autoroute

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/mock"
	"github.com/marmutapp/superbased-observer/tools/gwbench/timeline"
)

// Call is one request through an arm.
type Call struct {
	URL       string
	Key       string
	KeyHeader string
	Headers   map[string]string
	Host      string
	Dialect   timeline.Dialect
	Body      []byte
	// TimingHeader and TimingMetric name the response header that carries
	// the gateway's own decision time, in the Server-Timing syntax
	// ("route;dur=0.12", milliseconds). Empty means not read.
	TimingHeader string
	TimingMetric string
}

// Reply is what came back.
type Reply struct {
	Status int    `json:"status"`
	Err    string `json:"err,omitempty"`
	OK     bool   `json:"ok"`
	// Offsets from the send.
	TTFB  time.Duration `json:"ttfb_ns"`
	TTFT  time.Duration `json:"ttft_ns"`
	Total time.Duration `json:"total_ns"`
	// Model is the model the response names; Usage its tokens (input net
	// of cache reads).
	Model       string  `json:"model,omitempty"`
	Usage       Usage   `json:"usage"`
	UsageSeen   bool    `json:"usage_seen"`
	DecisionMs  float64 `json:"decision_ms,omitempty"`
	HasDecision bool    `json:"has_decision"`
	// StandIn is set when the response carried StandInHeader: the run is a
	// plumbing run.
	StandIn bool `json:"stand_in"`
}

// NewClient is the harness client for serial calls: keep-alive, no proxy,
// no compression, no redirects.
func NewClient(conns int) *http.Client {
	if conns <= 0 {
		conns = 64
	}
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:        conns,
		MaxIdleConnsPerHost: conns,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true,
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Do sends one call and reads the whole response, timing first byte and
// first token (the first non-empty content delta for a stream; the end of
// the body for a whole response).
func Do(ctx context.Context, c *http.Client, call Call) Reply {
	var r Reply
	start := time.Now()
	var fb atomic.Int64
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotFirstResponseByte: func() { fb.Store(int64(time.Since(start))) }})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, call.URL, bytes.NewReader(call.Body))
	if err != nil {
		r.Err = "build"
		return r
	}
	req.Header.Set("Content-Type", "application/json")
	if call.Key != "" {
		switch strings.ToLower(call.KeyHeader) {
		case "", "authorization":
			req.Header.Set("Authorization", "Bearer "+call.Key)
		default:
			req.Header.Set(call.KeyHeader, call.Key)
		}
	}
	if call.Dialect == timeline.Anthropic {
		req.Header.Set("anthropic-version", "2023-06-01")
	}
	for k, v := range call.Headers {
		req.Header.Set(k, v)
	}
	if call.Host != "" {
		req.Host = call.Host
	}
	resp, err := c.Do(req)
	if err != nil {
		r.Err = "transport: " + err.Error()
		r.Total = time.Since(start)
		return r
	}
	defer resp.Body.Close()
	r.Status = resp.StatusCode
	r.StandIn = resp.Header.Get(StandInHeader) != ""
	if call.TimingHeader != "" {
		r.DecisionMs, r.HasDecision = ParseServerTiming(resp.Header.Values(call.TimingHeader), call.TimingMetric)
	}
	stream := strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream")
	p := timeline.NewParser(call.Dialect)
	var whole []byte
	buf := make([]byte, 32*1024)
	var readErr error
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			at := int64(time.Since(start))
			if stream {
				p.Feed(buf[:n], at)
				if r.Model == "" {
					whole = append(whole, buf[:n]...)
					if m := streamModel(whole); m != "" {
						r.Model, whole = m, nil
					} else if len(whole) > 64*1024 {
						whole = whole[len(whole)-32*1024:]
					}
				}
			} else if len(whole) < 4<<20 {
				whole = append(whole, buf[:n]...)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			readErr = err
			break
		}
	}
	r.Total = time.Since(start)
	r.TTFB = time.Duration(fb.Load())
	tl := p.Close(int64(r.Total))
	if stream {
		r.TTFT = time.Duration(tl.FirstToken)
		r.Usage, r.UsageSeen = Usage{Input: tl.Usage.Input, Output: tl.Usage.Output}, tl.Usage.Seen
	} else {
		var has bool
		r.Model, r.Usage, r.UsageSeen, has = UsageFromBody(call.Dialect, whole)
		if has {
			r.TTFT = r.Total
			tl.ContentEvents = 1
		}
	}
	switch {
	case readErr != nil:
		r.Err = "read: " + readErr.Error()
	case resp.StatusCode != http.StatusOK:
		r.Err = "http_" + strconv.Itoa(resp.StatusCode)
	case tl.StreamError:
		r.Err = "stream_error"
	case tl.ContentEvents == 0:
		r.Err = "no_content"
	default:
		r.OK = true
	}
	return r
}

// streamModel finds the model a stream names in its first events (chat
// chunks carry "model"; Anthropic's message_start carries message.model;
// Responses' response.created carries response.model).
func streamModel(b []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		var v struct {
			Model   string `json:"model"`
			Message struct {
				Model string `json:"model"`
			} `json:"message"`
			Response struct {
				Model string `json:"model"`
			} `json:"response"`
		}
		if json.Unmarshal(bytes.TrimSpace(line[5:]), &v) != nil {
			continue
		}
		for _, m := range []string{v.Model, v.Message.Model, v.Response.Model} {
			if m != "" {
				return m
			}
		}
	}
	return ""
}

// UsageFromBody reads a whole (non-streamed) response: the model it names,
// its usage with the input netted of cache reads per dialect, whether usage
// was present, and whether it carried any content.
//   - openai-chat: prompt_tokens is GROSS (includes
//     prompt_tokens_details.cached_tokens), so input = prompt - cached;
//   - openai-responses: input_tokens is GROSS (includes
//     input_tokens_details.cached_tokens), netted the same way;
//   - anthropic: input_tokens is already NET; cache_read_input_tokens and
//     cache_creation_input_tokens are separate.
func UsageFromBody(d timeline.Dialect, body []byte) (model string, u Usage, seen, content bool) {
	var v struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Output []struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
		Usage *struct {
			PromptTokens        int64 `json:"prompt_tokens"`
			CompletionTokens    int64 `json:"completion_tokens"`
			PromptTokensDetails struct {
				CachedTokens int64 `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
			InputTokens        int64 `json:"input_tokens"`
			OutputTokens       int64 `json:"output_tokens"`
			InputTokensDetails struct {
				CachedTokens int64 `json:"cached_tokens"`
			} `json:"input_tokens_details"`
			CacheRead  int64 `json:"cache_read_input_tokens"`
			CacheWrite int64 `json:"cache_creation_input_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(body, &v) != nil {
		return "", Usage{}, false, false
	}
	for _, c := range v.Choices {
		content = content || c.Message.Content != ""
	}
	for _, c := range v.Content {
		content = content || c.Text != ""
	}
	for _, o := range v.Output {
		for _, c := range o.Content {
			content = content || c.Text != ""
		}
	}
	if v.Usage == nil {
		return v.Model, Usage{}, false, content
	}
	x := v.Usage
	switch d {
	case timeline.OpenAIChat:
		cached := x.PromptTokensDetails.CachedTokens
		u = Usage{Input: x.PromptTokens - cached, Output: x.CompletionTokens, CacheRead: cached}
	case timeline.OpenAIResponses:
		cached := x.InputTokensDetails.CachedTokens
		u = Usage{Input: x.InputTokens - cached, Output: x.OutputTokens, CacheRead: cached}
	default:
		u = Usage{Input: x.InputTokens, Output: x.OutputTokens, CacheRead: x.CacheRead, CacheWrite: x.CacheWrite}
	}
	if u.Input < 0 {
		u.Input = 0
	}
	return v.Model, u, true, content
}

// ParseServerTiming reads metric's dur (milliseconds) from Server-Timing
// header values ("route;dur=0.123, db;dur=4"). It reports false when the
// metric or its dur is absent.
func ParseServerTiming(values []string, metric string) (float64, bool) {
	for _, hv := range values {
		for _, entry := range strings.Split(hv, ",") {
			parts := strings.Split(strings.TrimSpace(entry), ";")
			if len(parts) == 0 || !strings.EqualFold(strings.TrimSpace(parts[0]), metric) {
				continue
			}
			for _, p := range parts[1:] {
				k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
				if !ok || !strings.EqualFold(k, "dur") {
					continue
				}
				f, err := strconv.ParseFloat(strings.Trim(val, `"`), 64)
				if err == nil && f >= 0 {
					return f, true
				}
			}
		}
	}
	return 0, false
}

// Mock is one gwbench mock upstream the harness reads and steers through
// its control routes (/_gwbench/log and /_gwbench/config).
type Mock struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// Delay is the first-byte delay the harness sets at each repeat's start
	// (negative = leave the mock's own setting).
	Delay time.Duration `json:"first_byte_delay_ns"`
}

// SetFirstByteDelay changes the mock's first-byte delay mid-run (a partial
// config update: every other knob is kept).
func (m Mock) SetFirstByteDelay(ctx context.Context, c *http.Client, d time.Duration) error {
	body, _ := json.Marshal(map[string]int64{"first_byte_delay_ns": int64(d)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, strings.TrimRight(m.URL, "/")+"/_gwbench/config", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("mock %s config: %w", m.Name, err)
	}
	defer resp.Body.Close()
	var got mock.Config
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		return fmt.Errorf("mock %s config: %w", m.Name, err)
	}
	if got.FirstByteDelay != d {
		return fmt.Errorf("mock %s config: delay %v after setting %v", m.Name, got.FirstByteDelay, d)
	}
	return nil
}

// Log reads the mock's request log after since.
func (m Mock) Log(ctx context.Context, c *http.Client, since uint64) ([]mock.LogEntry, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/_gwbench/log?since=%d", strings.TrimRight(m.URL, "/"), since), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mock %s log: %w", m.Name, err)
	}
	defer resp.Body.Close()
	var out []mock.LogEntry
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var e mock.LogEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			out = append(out, e)
		}
	}
	return out, sc.Err()
}

// HighWater is the mock's last log sequence number (0 for an empty log).
func (m Mock) HighWater(ctx context.Context, c *http.Client) (uint64, error) {
	es, err := m.Log(ctx, c, 0)
	if err != nil || len(es) == 0 {
		return 0, err
	}
	return es[len(es)-1].Seq, nil
}

// Tracker follows several mocks' logs from a high-water mark and names the
// mock that answered a request id.
type Tracker struct {
	Mocks  []Mock
	Client *http.Client
	hw     map[string]uint64
	seen   map[string][]mock.LogEntry // id -> entries, all mocks, receipt order per mock
	served map[string]string          // id -> mock name of the answering entry
}

// NewTracker starts every mock's log at its current end.
func NewTracker(ctx context.Context, c *http.Client, mocks []Mock) (*Tracker, error) {
	t := &Tracker{Mocks: mocks, Client: c, hw: map[string]uint64{}, seen: map[string][]mock.LogEntry{}, served: map[string]string{}}
	for _, m := range mocks {
		h, err := m.HighWater(ctx, c)
		if err != nil {
			return nil, err
		}
		t.hw[m.Name] = h
	}
	return t, nil
}

// Poll reads every mock's new log entries.
func (t *Tracker) Poll(ctx context.Context) error {
	for _, m := range t.Mocks {
		es, err := m.Log(ctx, t.Client, t.hw[m.Name])
		if err != nil {
			return err
		}
		for _, e := range es {
			t.hw[m.Name] = e.Seq
			t.seen[e.ID] = append(t.seen[e.ID], e)
			if e.Status == http.StatusOK && e.Fault == "" {
				t.served[e.ID] = m.Name
			}
		}
	}
	return nil
}

// Served names the mock that answered id ("" when none did).
func (t *Tracker) Served(id string) string { return t.served[id] }

// Entries is every log entry for id, across mocks, in receipt order.
func (t *Tracker) Entries(id string) []MockAttempt {
	es := append([]mock.LogEntry(nil), t.seen[id]...)
	sort.SliceStable(es, func(i, j int) bool { return es[i].RecvUnixNs < es[j].RecvUnixNs })
	var out []MockAttempt
	for _, e := range es {
		out = append(out, MockAttempt{ID: e.ID, Model: e.Model, Input: e.UsageInput, Output: e.UsageOutput, Status: e.Status, Fault: e.Fault})
	}
	return out
}
