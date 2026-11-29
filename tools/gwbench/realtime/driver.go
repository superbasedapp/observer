package realtime

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
)

// Target is one path to a realtime endpoint: the mock directly, or a gateway
// in front of it.
type Target struct {
	// Name labels the path in the results.
	Name string `json:"name"`
	// URL is the realtime endpoint, ws:// or wss:// (http and https are
	// accepted and dialled as such), its model in the query.
	URL string `json:"url"`
	// Header is sent on the upgrade (a gateway key among them); it never
	// reaches the results.
	Header http.Header `json:"-"`
	// InsecureTLS skips certificate verification (a self-signed test
	// gateway only).
	InsecureTLS bool `json:"insecure_tls,omitempty"`
}

// Turn is how a turn ends the user's speech.
type Turn string

// The two turn kinds.
const (
	// TurnCreate sends response.create (TTFA from it).
	TurnCreate Turn = "create"
	// TurnVAD appends audio and lets the upstream's server VAD start the
	// response (TTFA from the last append; the mock's VAD silence is in it
	// on every path alike).
	TurnVAD Turn = "vad"
)

// RunConfig is one measurement run on one path.
type RunConfig struct {
	// Turns is the number of responses asked for.
	Turns int
	// Turn is how each turn ends.
	Turn Turn
	// Appends and AppendInterval shape a TurnVAD turn's audio input.
	Appends        int
	AppendInterval time.Duration
	// BargeInEvery makes every Nth turn a barge-in turn (0: none): after
	// BargeInAfter audio deltas the client sends response.cancel.
	BargeInEvery int
	BargeInAfter int
	// TurnTimeout bounds one turn.
	TurnTimeout time.Duration
	// MockURL is the mock's http(s) base URL, to read back when it saw
	// each cancel ("" skips that measure).
	MockURL string
}

// RunDefaults returns a run of 20 response.create turns, every 4th a barge-in
// after 3 audio deltas.
func RunDefaults() RunConfig {
	return RunConfig{
		Turns: 20, Turn: TurnCreate, Appends: 5, AppendInterval: 20 * time.Millisecond,
		BargeInEvery: 4, BargeInAfter: 3, TurnTimeout: 30 * time.Second,
	}
}

// Result is one path's raw measurements, nanoseconds.
type Result struct {
	Target Target `json:"target"`
	// TTFA is each completed turn's time to first audio.
	TTFA *stats.Histogram `json:"ttfa_ns"`
	// AddedJitter is |client gap - mock gap| per audio delta after the
	// first of its response.
	AddedJitter *stats.Histogram `json:"added_jitter_ns"`
	// BargeInLastAudio is, per barge-in turn, the cancel to the last audio
	// delta of that response received (0 when none came after it).
	BargeInLastAudio *stats.Histogram `json:"barge_in_last_audio_ns"`
	// BargeInMockSeen is, per barge-in turn, the cancel to the mock reading
	// it (needs MockURL).
	BargeInMockSeen *stats.Histogram `json:"barge_in_mock_seen_ns"`
	// AudioAfterCancel counts audio deltas received after a cancel.
	AudioAfterCancel int `json:"audio_after_cancel"`
	// Turns and Failed count the turns run and the ones that did not end
	// with a response.done.
	Turns  int      `json:"turns"`
	Failed int      `json:"failed"`
	Errors []string `json:"errors,omitempty"`
}

// cancelMark is one barge-in turn's cancel: its response and when the
// client sent it.
type cancelMark struct {
	response string
	sentNS   int64
}

// Run measures one path: it opens one session and runs cfg.Turns turns.
func Run(ctx context.Context, t Target, cfg RunConfig) (Result, error) {
	res := Result{
		Target: t, TTFA: stats.NewHistogram(), AddedJitter: stats.NewHistogram(),
		BargeInLastAudio: stats.NewHistogram(), BargeInMockSeen: stats.NewHistogram(),
	}
	if cfg.Turns < 1 {
		return res, errors.New("realtime.Run: at least one turn")
	}
	if cfg.TurnTimeout <= 0 {
		cfg.TurnTimeout = 30 * time.Second
	}
	opts := &websocket.DialOptions{HTTPHeader: t.Header.Clone(), CompressionMode: websocket.CompressionDisabled}
	if t.InsecureTLS {
		opts.HTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // benchmark TLS cells use a throwaway self-signed cert
	}
	c, resp, err := websocket.Dial(ctx, t.URL, opts)
	if err != nil {
		if resp != nil {
			return res, fmt.Errorf("realtime.Run: %s: handshake %d: %w", t.Name, resp.StatusCode, err)
		}
		return res, fmt.Errorf("realtime.Run: %s: %w", t.Name, err)
	}
	defer func() { _ = c.CloseNow() }()
	c.SetReadLimit(16 << 20)
	if err := waitFor(ctx, c, cfg.TurnTimeout, "session.created"); err != nil {
		return res, fmt.Errorf("realtime.Run: %s: %w", t.Name, err)
	}
	var marks []cancelMark
	for i := 1; i <= cfg.Turns; i++ {
		bargeIn := cfg.BargeInEvery > 0 && i%cfg.BargeInEvery == 0
		mark, err := runTurn(ctx, c, cfg, bargeIn, &res)
		res.Turns++
		if err != nil {
			res.Failed++
			if len(res.Errors) < 20 {
				res.Errors = append(res.Errors, err.Error())
			}
			if ctx.Err() != nil || errors.Is(err, errSessionLost) {
				break
			}
			continue
		}
		if mark != nil {
			marks = append(marks, *mark)
		}
	}
	_ = c.Close(websocket.StatusNormalClosure, "")
	if cfg.MockURL != "" && len(marks) > 0 {
		seen, err := readCancels(ctx, cfg.MockURL)
		if err != nil {
			return res, fmt.Errorf("realtime.Run: %s: %w", t.Name, err)
		}
		for _, m := range marks {
			if at, ok := seen[m.response]; ok {
				res.BargeInMockSeen.Record(max(0, at-m.sentNS))
			}
		}
	}
	return res, nil
}

// errSessionLost ends a run: the connection failed.
var errSessionLost = errors.New("the session was lost")

// runTurn is one turn: end the user's speech, then read the response to its
// response.done, recording TTFA, the audio gaps and, on a barge-in turn,
// the cancel and the audio after it.
func runTurn(ctx context.Context, c *websocket.Conn, cfg RunConfig, bargeIn bool, res *Result) (*cancelMark, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.TurnTimeout)
	defer cancel()
	var start time.Time
	switch cfg.Turn {
	case TurnVAD:
		chunk := base64.StdEncoding.EncodeToString(make([]byte, 3200))
		for k := 0; k < max(1, cfg.Appends); k++ {
			if k > 0 && cfg.AppendInterval > 0 {
				time.Sleep(cfg.AppendInterval)
			}
			if err := sendJSON(ctx, c, map[string]any{"type": "input_audio_buffer.append", "audio": chunk}); err != nil {
				return nil, fmt.Errorf("%w: %w", errSessionLost, err)
			}
			start = time.Now()
		}
	default:
		start = time.Now()
		if err := sendJSON(ctx, c, map[string]any{"type": "response.create", "response": map[string]any{}}); err != nil {
			return nil, fmt.Errorf("%w: %w", errSessionLost, err)
		}
	}
	var (
		responseID          string
		audio               int
		lastRecv, lastSent  int64
		mark                *cancelMark
		cancelAt, lastAfter time.Time
	)
	for {
		_, msg, err := c.Read(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("turn timed out after %d audio deltas", audio)
			}
			return nil, fmt.Errorf("%w: %w", errSessionLost, err)
		}
		recv := time.Now()
		var ev struct {
			Type     string          `json:"type"`
			Response json.RawMessage `json:"response"`
			SentAt   int64           `json:"gwbench_sent_unix_ns"`
			Error    json.RawMessage `json:"error"`
		}
		if json.Unmarshal(msg, &ev) != nil {
			continue
		}
		switch ev.Type {
		case "response.created":
			var r struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(ev.Response, &r)
			responseID = r.ID
		case "response.output_audio.delta", "response.audio.delta":
			if !cancelAt.IsZero() {
				res.AudioAfterCancel++
				lastAfter = recv
				continue
			}
			audio++
			if audio == 1 {
				res.TTFA.Record(recv.Sub(start).Nanoseconds())
			} else if ev.SentAt > 0 && lastSent > 0 {
				added := (recv.UnixNano() - lastRecv) - (ev.SentAt - lastSent)
				res.AddedJitter.Record(abs(added))
			}
			lastRecv, lastSent = recv.UnixNano(), ev.SentAt
			if bargeIn && audio == max(1, cfg.BargeInAfter) {
				cancelAt = time.Now()
				mark = &cancelMark{response: responseID, sentNS: cancelAt.UnixNano()}
				if err := sendJSON(ctx, c, map[string]any{"type": "response.cancel"}); err != nil {
					return nil, fmt.Errorf("%w: %w", errSessionLost, err)
				}
			}
		case "response.done":
			if mark != nil {
				last := int64(0)
				if !lastAfter.IsZero() {
					last = lastAfter.Sub(cancelAt).Nanoseconds()
				}
				res.BargeInLastAudio.Record(last)
			}
			if audio == 0 {
				return mark, errors.New("a response with no audio")
			}
			return mark, nil
		case "error":
			return nil, fmt.Errorf("error event: %s", strings.TrimSpace(string(ev.Error)))
		}
	}
}

// waitFor reads events until one of type typ arrives.
func waitFor(ctx context.Context, c *websocket.Conn, timeout time.Duration, typ string) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		_, msg, err := c.Read(ctx)
		if err != nil {
			return fmt.Errorf("waiting for %s: %w", typ, err)
		}
		var ev struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(msg, &ev) == nil && ev.Type == typ {
			return nil
		}
	}
}

func sendJSON(ctx context.Context, c *websocket.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.Write(ctx, websocket.MessageText, b)
}

// readCancels reads the mock's cancels.
func readCancels(ctx context.Context, base string) (map[string]int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+CancelsPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mock cancels: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mock cancels: status %d", resp.StatusCode)
	}
	out := map[string]int64{}
	return out, json.NewDecoder(resp.Body).Decode(&out)
}

func abs(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
