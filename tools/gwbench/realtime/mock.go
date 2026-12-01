package realtime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// CancelsPath is the mock's read-back of the cancels it saw: GET answers a
// JSON object of response id to the wall-clock time (Unix nanoseconds) the
// mock read that response's response.cancel.
const CancelsPath = "/_gwbench/realtime/cancels"

// SentAtField is the field of each audio delta carrying the mock's send
// time (Unix nanoseconds). It is a number, so a gateway's guard that decodes
// realtime events does not read it as text.
const SentAtField = "gwbench_sent_unix_ns"

// Config shapes the mock's responses.
type Config struct {
	// FirstAudioDelay is the time from the start of a response to its first
	// audio delta.
	FirstAudioDelay time.Duration `json:"first_audio_delay"`
	// DeltaInterval is the gap between audio deltas.
	DeltaInterval time.Duration `json:"delta_interval"`
	// Jitter adds a uniform offset in [-Jitter, +Jitter] to each gap
	// (deterministic per Seed and response).
	Jitter time.Duration `json:"jitter"`
	// AudioDeltas is the number of audio deltas per response.
	AudioDeltas int `json:"audio_deltas"`
	// DeltaBytes is the audio bytes per delta (sent base64).
	DeltaBytes int `json:"delta_bytes"`
	// ServerVAD answers each turn of audio input with a response of its
	// own, VADSilence after the last append, as a server VAD does.
	ServerVAD bool `json:"server_vad"`
	// VADSilence is the silence that ends a turn under ServerVAD.
	VADSilence time.Duration `json:"vad_silence"`
	// The usage each response reports in its response.done.
	InputTextTokens   int64 `json:"input_text_tokens"`
	InputAudioTokens  int64 `json:"input_audio_tokens"`
	OutputTextTokens  int64 `json:"output_text_tokens"`
	OutputAudioTokens int64 `json:"output_audio_tokens"`
	// Seed seeds the jitter.
	Seed int64 `json:"seed"`
}

// Defaults is a 24 kHz PCM16 voice response's shape: first audio after
// 300 ms, a 100 ms delta every 100 ms, 20 deltas (2 s of speech).
func Defaults() Config {
	return Config{
		FirstAudioDelay: 300 * time.Millisecond, DeltaInterval: 100 * time.Millisecond, AudioDeltas: 20,
		DeltaBytes: 4800, VADSilence: 200 * time.Millisecond,
		InputTextTokens: 120, InputAudioTokens: 400, OutputTextTokens: 30, OutputAudioTokens: 200, Seed: 1,
	}
}

// BindFlags binds the config's fields to flags of fs.
func (c *Config) BindFlags(fs *flag.FlagSet) {
	fs.DurationVar(&c.FirstAudioDelay, "first-audio-delay", c.FirstAudioDelay, "time from the start of a response to its first audio delta")
	fs.DurationVar(&c.DeltaInterval, "delta-interval", c.DeltaInterval, "gap between audio deltas")
	fs.DurationVar(&c.Jitter, "jitter", c.Jitter, "uniform jitter added to each gap, +/-")
	fs.IntVar(&c.AudioDeltas, "audio-deltas", c.AudioDeltas, "audio deltas per response")
	fs.IntVar(&c.DeltaBytes, "delta-bytes", c.DeltaBytes, "audio bytes per delta")
	fs.BoolVar(&c.ServerVAD, "server-vad", c.ServerVAD, "answer each turn of audio input with a response (server VAD)")
	fs.DurationVar(&c.VADSilence, "vad-silence", c.VADSilence, "silence after the last append that ends a turn under server VAD")
	fs.Int64Var(&c.InputTextTokens, "usage-input-text", c.InputTextTokens, "input text tokens each response reports")
	fs.Int64Var(&c.InputAudioTokens, "usage-input-audio", c.InputAudioTokens, "input audio tokens each response reports")
	fs.Int64Var(&c.OutputTextTokens, "usage-output-text", c.OutputTextTokens, "output text tokens each response reports")
	fs.Int64Var(&c.OutputAudioTokens, "usage-output-audio", c.OutputAudioTokens, "output audio tokens each response reports")
	fs.Int64Var(&c.Seed, "seed", c.Seed, "jitter seed")
}

// Mock is the WebSocket mock upstream: every request but CancelsPath is
// accepted as a realtime session.
type Mock struct {
	cfg Config

	mu      sync.Mutex
	seq     int64
	cancels map[string]int64
}

// NewMock returns a mock with cfg.
func NewMock(cfg Config) *Mock {
	if cfg.AudioDeltas < 1 {
		cfg.AudioDeltas = 1
	}
	if cfg.DeltaBytes < 1 {
		cfg.DeltaBytes = 1
	}
	return &Mock{cfg: cfg, cancels: map[string]int64{}}
}

// Cancels returns a copy of the cancels the mock saw (response id to the
// Unix nanoseconds it read the cancel at).
func (m *Mock) Cancels() map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]int64, len(m.cancels))
	for k, v := range m.cancels {
		out[k] = v
	}
	return out
}

// ServeHTTP implements http.Handler.
func (m *Mock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == CancelsPath {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(m.Cancels())
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled, Subprotocols: []string{"realtime"},
	})
	if err != nil {
		return
	}
	c.SetReadLimit(16 << 20)
	s := &session{m: m, c: c, model: r.URL.Query().Get("model")}
	s.run(r.Context())
}

func (m *Mock) nextID(prefix string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	return fmt.Sprintf("%s_%06d", prefix, m.seq)
}

func (m *Mock) noteCancel(responseID string, at int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cancels[responseID] = at
}

// session is one connection.
type session struct {
	m     *Mock
	c     *websocket.Conn
	model string

	mu       sync.Mutex
	active   *response
	vad      *time.Timer
	speaking bool
	turns    int64
}

// response is one in-flight response.
type response struct {
	id     string
	cancel chan struct{}
	once   sync.Once
}

func (s *session) send(ctx context.Context, ev map[string]any) error {
	ev["event_id"] = s.m.nextID("event")
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return s.c.Write(ctx, websocket.MessageText, b)
}

func (s *session) run(ctx context.Context) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	defer func() { _ = s.c.CloseNow() }()
	if err := s.send(ctx, map[string]any{
		"type": "session.created",
		"session": map[string]any{
			"id": s.m.nextID("sess"), "object": "realtime.session", "type": "realtime", "model": s.model,
		},
	}); err != nil {
		return
	}
	for {
		_, msg, err := s.c.Read(ctx)
		if err != nil {
			return
		}
		var ev struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(msg, &ev) != nil {
			_ = s.send(ctx, errorEvent("invalid_event", "the event is not JSON"))
			continue
		}
		s.handle(ctx, ev.Type, msg)
	}
}

// handle is the mock's client-event table.
func (s *session) handle(ctx context.Context, typ string, msg []byte) {
	switch typ {
	case "session.update":
		_ = s.send(ctx, map[string]any{"type": "session.updated", "session": map[string]any{"model": s.model}})
	case "response.create":
		s.startResponse(ctx)
	case "response.cancel":
		s.cancelResponse(ctx)
	case "input_audio_buffer.append":
		s.append(ctx)
	case "input_audio_buffer.commit":
		_ = s.send(ctx, map[string]any{"type": "input_audio_buffer.committed", "item_id": s.m.nextID("item")})
	case "input_audio_buffer.clear":
		_ = s.send(ctx, map[string]any{"type": "input_audio_buffer.cleared"})
	case "conversation.item.create":
		var in struct {
			Item map[string]any `json:"item"`
		}
		_ = json.Unmarshal(msg, &in)
		if in.Item == nil {
			in.Item = map[string]any{}
		}
		in.Item["id"] = s.m.nextID("item")
		_ = s.send(ctx, map[string]any{"type": "conversation.item.added", "item": in.Item})
	default:
		_ = s.send(ctx, errorEvent("unknown_event", "the mock does not handle "+typ))
	}
}

func errorEvent(code, message string) map[string]any {
	return map[string]any{"type": "error", "error": map[string]any{"type": "invalid_request_error", "code": code, "message": message}}
}

// append is one input audio chunk: under server VAD, the first of a turn
// starts speech, and VADSilence after the last one the turn ends and a
// response starts.
func (s *session) append(ctx context.Context) {
	if !s.m.cfg.ServerVAD {
		return
	}
	s.mu.Lock()
	first := !s.speaking
	s.speaking = true
	if s.vad != nil {
		s.vad.Stop()
	}
	s.vad = time.AfterFunc(s.m.cfg.VADSilence, func() {
		s.mu.Lock()
		s.speaking = false
		s.mu.Unlock()
		item := s.m.nextID("item")
		_ = s.send(ctx, map[string]any{"type": "input_audio_buffer.speech_stopped", "audio_end_ms": 0, "item_id": item})
		_ = s.send(ctx, map[string]any{"type": "input_audio_buffer.committed", "item_id": item})
		s.startResponse(ctx)
	})
	s.mu.Unlock()
	if first {
		_ = s.send(ctx, map[string]any{"type": "input_audio_buffer.speech_started", "audio_start_ms": 0, "item_id": s.m.nextID("item")})
	}
}

// startResponse starts a response unless one is in flight (the API refuses
// a second one with an error event).
func (s *session) startResponse(ctx context.Context) {
	s.mu.Lock()
	if s.active != nil {
		s.mu.Unlock()
		_ = s.send(ctx, errorEvent("conversation_already_has_active_response", "a response is in progress"))
		return
	}
	r := &response{id: s.m.nextID("resp"), cancel: make(chan struct{})}
	s.active = r
	s.turns++
	turn := s.turns
	s.mu.Unlock()
	go s.speak(ctx, r, turn)
}

// cancelResponse is a client's response.cancel: it records when the mock
// read it and stops the response in flight.
func (s *session) cancelResponse(ctx context.Context) {
	at := time.Now().UnixNano()
	s.mu.Lock()
	r := s.active
	s.mu.Unlock()
	if r == nil {
		_ = s.send(ctx, errorEvent("response_cancel_not_active", "no response is in progress"))
		return
	}
	s.m.noteCancel(r.id, at)
	r.once.Do(func() { close(r.cancel) })
}

// speak streams one response: its opening events, the audio deltas (each
// with its transcript word), then its closing events and response.done
// with the configured usage; a cancel ends the audio at once and answers a
// cancelled response.done.
func (s *session) speak(ctx context.Context, r *response, turn int64) {
	defer func() {
		s.mu.Lock()
		if s.active == r {
			s.active = nil
		}
		s.mu.Unlock()
	}()
	cfg := s.m.cfg
	item := s.m.nextID("item")
	base := map[string]any{"response_id": r.id, "item_id": item, "output_index": 0, "content_index": 0}
	with := func(typ string, kv ...any) map[string]any {
		ev := map[string]any{"type": typ}
		for k, v := range base {
			ev[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			ev[kv[i].(string)] = kv[i+1]
		}
		return ev
	}
	_ = s.send(ctx, map[string]any{"type": "response.created", "response": map[string]any{
		"id": r.id, "object": "realtime.response", "status": "in_progress", "output": []any{},
	}})
	_ = s.send(ctx, map[string]any{"type": "response.output_item.added", "response_id": r.id, "output_index": 0, "item": map[string]any{
		"id": item, "object": "realtime.item", "type": "message", "status": "in_progress", "role": "assistant", "content": []any{},
	}})
	_ = s.send(ctx, with("response.content_part.added", "part", map[string]any{"type": "output_audio", "transcript": ""}))
	rng := rand.New(rand.NewSource(cfg.Seed + turn)) //nolint:gosec // deterministic mock jitter, not security
	audio := base64.StdEncoding.EncodeToString(make([]byte, cfg.DeltaBytes))
	var words []string
	wait := cfg.FirstAudioDelay
	cancelled := false
	for i := 0; i < cfg.AudioDeltas && !cancelled; i++ {
		if !sleep(ctx, r.cancel, wait) {
			cancelled = true
			break
		}
		word := fmt.Sprintf("word%d ", i)
		words = append(words, word)
		_ = s.send(ctx, with("response.output_audio_transcript.delta", "delta", word))
		_ = s.send(ctx, with("response.output_audio.delta", "delta", audio, SentAtField, time.Now().UnixNano()))
		wait = cfg.DeltaInterval
		if cfg.Jitter > 0 {
			wait += time.Duration(rng.Int63n(int64(2*cfg.Jitter)+1)) - cfg.Jitter
			if wait < 0 {
				wait = 0
			}
		}
	}
	select {
	case <-r.cancel:
		cancelled = true
	default:
	}
	transcript := strings.Join(words, "")
	status := map[string]any{"status": "completed", "status_details": nil}
	if cancelled {
		status = map[string]any{"status": "cancelled", "status_details": map[string]any{"type": "cancelled", "reason": "client_cancelled"}}
	} else {
		_ = s.send(ctx, with("response.output_audio.done"))
		_ = s.send(ctx, with("response.output_audio_transcript.done", "transcript", transcript))
		_ = s.send(ctx, with("response.content_part.done", "part", map[string]any{"type": "output_audio", "transcript": transcript}))
		_ = s.send(ctx, map[string]any{"type": "response.output_item.done", "response_id": r.id, "output_index": 0, "item": map[string]any{
			"id": item, "object": "realtime.item", "type": "message", "status": "completed", "role": "assistant",
			"content": []any{map[string]any{"type": "output_audio", "transcript": transcript}},
		}})
	}
	done := map[string]any{
		"id": r.id, "object": "realtime.response",
		"output": []any{map[string]any{
			"id": item, "object": "realtime.item", "type": "message", "role": "assistant",
			"content": []any{map[string]any{"type": "output_audio", "transcript": transcript}},
		}},
		"usage": map[string]any{
			"total_tokens":  cfg.InputTextTokens + cfg.InputAudioTokens + cfg.OutputTextTokens + cfg.OutputAudioTokens,
			"input_tokens":  cfg.InputTextTokens + cfg.InputAudioTokens,
			"output_tokens": cfg.OutputTextTokens + cfg.OutputAudioTokens,
			"input_token_details": map[string]any{
				"text_tokens": cfg.InputTextTokens, "audio_tokens": cfg.InputAudioTokens, "cached_tokens": 0,
			},
			"output_token_details": map[string]any{"text_tokens": cfg.OutputTextTokens, "audio_tokens": cfg.OutputAudioTokens},
		},
	}
	for k, v := range status {
		done[k] = v
	}
	// The response stops being active before its response.done goes out: a
	// client that answers response.done with the next response.create must
	// not race the deferred clear into conversation_already_has_active_response.
	s.mu.Lock()
	if s.active == r {
		s.active = nil
	}
	s.mu.Unlock()
	_ = s.send(ctx, map[string]any{"type": "response.done", "response": done})
}

// sleep waits d, false when the response was cancelled (or the session
// ended) first.
func sleep(ctx context.Context, cancel <-chan struct{}, d time.Duration) bool {
	if d <= 0 {
		select {
		case <-cancel:
			return false
		case <-ctx.Done():
			return false
		default:
			return true
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-cancel:
		return false
	case <-ctx.Done():
		return false
	}
}
