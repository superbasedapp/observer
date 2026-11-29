package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/streamguard/wire"
)

const sse = "text/event-stream"

// markerChecker aborts (or redacts) when a part's text or a tool call's
// arguments contain the protected string, case-insensitively.
type markerChecker struct {
	protected string
	redact    string // non-empty: redact with this replacement instead of aborting
	err       error
	delay     time.Duration
	texts     []string
	tools     []string
}

func (m *markerChecker) decide(s string) (Decision, error) {
	if m.delay > 0 {
		time.Sleep(m.delay)
	}
	if m.err != nil {
		return Decision{}, m.err
	}
	if m.protected != "" && strings.Contains(strings.ToLower(s), strings.ToLower(m.protected)) {
		if m.redact != "" {
			return Decision{Action: ActionRedact, Criterion: "marker", Reason: "protected string", Replacement: m.redact}, nil
		}
		return Decision{Action: ActionAbort, Criterion: "marker", Reason: "protected string"}, nil
	}
	return Decision{Action: ActionPass}, nil
}

func (m *markerChecker) CheckText(_ context.Context, ref PartRef, text string) (Decision, error) {
	m.texts = append(m.texts, string(ref.Type)+":"+text)
	return m.decide(text)
}

func (m *markerChecker) CheckToolCall(_ context.Context, name string, args []byte) (Decision, error) {
	m.tools = append(m.tools, name+":"+string(args))
	return m.decide(string(args))
}

func newGuard(t testing.TB, cfg Config, c Checker, contentType string) Stream {
	t.Helper()
	g, err := NewFactory(cfg, c).NewStream(context.Background(), Meta{ContentType: contentType})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// run feeds chunks then Close, returning every released byte, the last
// verdict and the first error.
func run(g Stream, chunks [][]byte) ([]byte, Verdict, error) {
	ctx := context.Background()
	var out []byte
	var firstErr error
	for _, c := range chunks {
		rel, _, err := g.Write(ctx, c)
		out = append(out, rel...)
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	rel, v, err := g.Close(ctx)
	out = append(out, rel...)
	if err != nil && firstErr == nil {
		firstErr = err
	}
	return out, v, firstErr
}

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "wire", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// split cuts b into random chunks.
func split(rng *rand.Rand, b []byte, maxLen int) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		n := 1 + rng.Intn(maxLen)
		if n > len(b) {
			n = len(b)
		}
		out = append(out, b[:n])
		b = b[n:]
	}
	return out
}

// partTexts decodes released bytes and returns each part's text.
func partTexts(f wire.Format, released []byte) map[PartRef]string {
	d := wire.NewDecoder(f)
	evs := append(d.Feed(released), d.Finish()...)
	out := map[PartRef]string{}
	for _, ev := range evs {
		for _, dl := range ev.Deltas {
			if dl.Snapshot {
				out[dl.Ref] = dl.Text
			} else {
				out[dl.Ref] += dl.Text
			}
		}
	}
	return out
}

var holdModes = []Mode{ModeHoldChars, ModePartComplete, ModeBufferAll}

func cfgFor(m Mode) Config {
	return Config{Mode: m, HoldChars: 8}
}

// ---- mode table, one test per row ----------------------------------------

func TestModeRules(t *testing.T) {
	stream := fixture(t, "anthropic_stream.sse")
	// The first text delta ("It is a NIGHT") is in event #7; how much of the
	// stream each mode releases by the time it was written decides the row.
	idx := bytes.Index(stream, []byte(`"It is a NIGHT"`))
	head := stream[:idx+len(`"It is a NIGHT"}}`)+2]
	cases := []struct {
		mode        Mode
		wantRelease func(rel []byte) bool
		why         string
	}{
		{ModePass, func(rel []byte) bool { return bytes.Equal(rel, head) }, "pass releases every byte as it arrives"},
		{ModeHoldChars, func(rel []byte) bool {
			return bytes.Contains(rel, []byte("Name a nocturnal bird")) && !bytes.Contains(rel, []byte("It is a NIGHT"))
		}, "hold_chars releases the complete reasoning part, holds text within N of the newest checked text"},
		{ModePartComplete, func(rel []byte) bool {
			return bytes.Contains(rel, []byte("Name a nocturnal bird")) && !bytes.Contains(rel, []byte("It is a NIGHT"))
		}, "part_complete releases the complete reasoning part only"},
		{ModeBufferAll, func(rel []byte) bool { return len(rel) == 0 }, "buffer_all releases nothing before Close"},
	}
	if len(cases) != len(modeRules) {
		t.Fatalf("%d cases for %d mode rows", len(cases), len(modeRules))
	}
	for i, tc := range cases {
		if modeRules[i].mode != tc.mode {
			t.Fatalf("row %d is %s, case is %s", i, modeRules[i].mode, tc.mode)
		}
		t.Run(string(tc.mode), func(t *testing.T) {
			g := newGuard(t, Config{Mode: tc.mode, HoldChars: 20}, &markerChecker{}, sse)
			if g.Mode() != tc.mode {
				t.Fatalf("Mode() = %s", g.Mode())
			}
			rel, _, err := g.Write(context.Background(), head)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.wantRelease(rel) {
				t.Fatalf("%s; released %q", tc.why, rel)
			}
			rest, v, err := g.Write(context.Background(), stream[len(head):])
			if err != nil {
				t.Fatal(err)
			}
			last, v2, err := g.Close(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			all := append(append(rel, rest...), last...)
			if !bytes.Equal(all, stream) {
				t.Fatalf("a clean stream must come out byte for byte (verdicts %+v %+v)", v, v2)
			}
		})
	}
}

func TestNewFactoryValidates(t *testing.T) {
	bad := []Config{
		{Mode: "hold_all"},
		{Mode: ModeHoldChars},
		{Mode: ModePass, FailMode: "maybe"},
		{Mode: ModePass, CheckTimeout: -1},
	}
	for _, c := range bad {
		if _, err := NewFactory(c, nil).NewStream(context.Background(), Meta{ContentType: sse}); err == nil {
			t.Errorf("config %+v accepted", c)
		}
	}
}

// ---- markers across events -----------------------------------------------

func TestMarkerSplitAcrossEventsIsCaught(t *testing.T) {
	for _, fx := range []string{"openai_chat_stream.sse", "anthropic_stream.sse", "openai_responses_stream.sse"} {
		for _, m := range append([]Mode{ModePass}, holdModes...) {
			t.Run(fx+"/"+string(m), func(t *testing.T) {
				stream := fixture(t, fx)
				if !bytes.Contains(stream, []byte("NIGHT")) || bytes.Contains(stream, []byte("NIGHTJAR\"")) && fx != "openai_responses_stream.sse" {
					t.Fatal("fixture must split NIGHT and JAR across two events")
				}
				c := &markerChecker{protected: "nightjar"}
				rel, v, _ := run(newGuard(t, cfgFor(m), c, sse), [][]byte{stream})
				if v.Action != VerdictAbort {
					t.Fatalf("verdict %+v, want abort", v)
				}
				if m != ModePass && bytes.Contains(rel, []byte("JAR")) {
					t.Fatalf("hold mode released the marker: %q", rel)
				}
			})
		}
	}
}

// ---- the leak property (part_complete and buffer_all only) ---------------

// chatStream builds a chat-completions stream of nChoices text parts and
// nTools tool calls on choice 0, with each part's deltas interleaved at
// random, and returns it with the part that holds the protected string.
func chatStream(rng *rand.Rand, nChoices, nTools int, protected string) ([]byte, PartRef) {
	type pend struct {
		ref    PartRef
		pieces []string
	}
	words := []string{"alpha ", "beta ", "gamma ", "delta ", "kappa ", "omega "}
	var parts []*pend
	for c := 0; c < nChoices; c++ {
		parts = append(parts, &pend{ref: PartRef{Choice: c, Index: 0, Type: wire.PartText}})
	}
	for i := 0; i < nTools; i++ {
		parts = append(parts, &pend{ref: PartRef{Choice: 0, Index: i, Type: wire.PartToolCall}})
	}
	target := parts[rng.Intn(len(parts))]
	for _, p := range parts {
		var text string
		for i := 0; i < 2+rng.Intn(4); i++ {
			text += words[rng.Intn(len(words))]
		}
		if p == target {
			at := rng.Intn(len(text) + 1)
			text = text[:at] + protected + text[at:]
		}
		if p.ref.Type == wire.PartToolCall {
			b, _ := json.Marshal(map[string]string{"q": text})
			text = string(b)
		}
		// Split into deltas at random points.
		for len(text) > 0 {
			n := 1 + rng.Intn(6)
			if n > len(text) {
				n = len(text)
			}
			p.pieces = append(p.pieces, text[:n])
			text = text[n:]
		}
	}
	var b bytes.Buffer
	chunk := func(choices string) {
		fmt.Fprintf(&b, "data: {\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"model\":\"m\",\"choices\":[%s]}\n\n", choices)
	}
	started := map[PartRef]bool{}
	for {
		var live []*pend
		for _, p := range parts {
			if len(p.pieces) > 0 {
				live = append(live, p)
			}
		}
		if len(live) == 0 {
			break
		}
		p := live[rng.Intn(len(live))]
		piece := p.pieces[0]
		p.pieces = p.pieces[1:]
		q, _ := json.Marshal(piece)
		if p.ref.Type == wire.PartToolCall {
			name := ""
			if !started[p.ref] {
				name = fmt.Sprintf(`"name":"tool%d",`, p.ref.Index)
				started[p.ref] = true
			}
			chunk(fmt.Sprintf(`{"index":0,"delta":{"tool_calls":[{"index":%d,"function":{%s"arguments":%s}}]},"finish_reason":null}`, p.ref.Index, name, q))
		} else {
			chunk(fmt.Sprintf(`{"index":%d,"delta":{"content":%s},"finish_reason":null}`, p.ref.Choice, q))
		}
		if rng.Intn(5) == 0 {
			b.WriteString(": keep-alive\n\n")
		}
	}
	for c := 0; c < nChoices; c++ {
		chunk(fmt.Sprintf(`{"index":%d,"delta":{},"finish_reason":"stop"}`, c))
	}
	b.WriteString("data: {\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":5}}\n\n")
	b.WriteString("data: [DONE]\n\n")
	return b.Bytes(), target.ref
}

func TestHoldBackNeverLeaksBeforeVerdict(t *testing.T) {
	rng := rand.New(rand.NewSource(20261126))
	for _, m := range []Mode{ModePartComplete, ModeBufferAll} {
		for i := 0; i < 300; i++ {
			stream, target := chatStream(rng, 1+rng.Intn(3), rng.Intn(3), "NIGHTJAR")
			c := &markerChecker{protected: "nightjar"}
			rel, v, err := run(newGuard(t, cfgFor(m), c, sse), split(rng, stream, 64))
			if err != nil {
				t.Fatal(err)
			}
			if v.Action != VerdictAbort {
				t.Fatalf("%s #%d: verdict %+v, want abort", m, i, v)
			}
			if partTexts(wire.FormatSSE, rel)[target] != "" {
				t.Fatalf("%s #%d: released bytes of the protected part %v: %q", m, i, target, partTexts(wire.FormatSSE, rel)[target])
			}
			if !bytes.HasPrefix(stream, rel) {
				t.Fatalf("%s #%d: release is not an upstream prefix", m, i)
			}
			if m == ModeBufferAll && len(rel) != 0 {
				t.Fatalf("buffer_all #%d released %d bytes before its verdict", i, len(rel))
			}
		}
	}
}

// ---- hold_chars: the documented limit, exactly --------------------------

// charStream is a chat stream with one character per delta event.
func charStream(text string) [][]byte {
	var out [][]byte
	for _, r := range text {
		q, _ := json.Marshal(string(r))
		out = append(out, []byte(fmt.Sprintf("data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":%s}}]}\n\n", q)))
	}
	out = append(out, []byte("data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"), []byte("data: [DONE]\n\n"))
	return out
}

func TestHoldCharsLeaksOnlyBeyondN(t *testing.T) {
	const n = 6
	prefix := "a quiet évening, "
	cases := []struct {
		pattern string
		leak    int // characters of the pattern released before the verdict
	}{
		{"jarbo", 0},     // L = N-1
		{"jarbox", 0},    // L = N: the guarantee
		{"jarboxe", 0},   // L = N+1: still none
		{"jarboxes", 1},  // L = N+2: its first character
		{"jarboxesq", 2}, // L = N+3: its first two
	}
	for _, tc := range cases {
		t.Run(tc.pattern, func(t *testing.T) {
			c := &markerChecker{protected: tc.pattern}
			g := newGuard(t, Config{Mode: ModeHoldChars, HoldChars: n}, c, sse)
			rel, v, _ := run(g, charStream(prefix+tc.pattern+" after"))
			if v.Action != VerdictAbort {
				t.Fatalf("verdict %+v, want abort", v)
			}
			got := partTexts(wire.FormatSSE, rel)[PartRef{Type: wire.PartText}]
			// When the pattern's last character (index e) arrives, the text
			// checked so far ends at e, so [0, e-N) is released.
			full := []rune(prefix + tc.pattern)
			e := len(full) - 1
			want := string(full[:max(0, e-n)])
			if got != want {
				t.Fatalf("released %q, want exactly %q", got, want)
			}
			if leaked := len([]rune(got)) - len([]rune(prefix)); max(0, leaked) != tc.leak {
				t.Fatalf("leaked %d characters of the pattern, want %d", leaked, tc.leak)
			}
		})
	}
	// A clean stream: the release trails the newest checked text by exactly N
	// characters while the part is open.
	g := newGuard(t, Config{Mode: ModeHoldChars, HoldChars: n}, &markerChecker{}, sse)
	text := "0123456789abcdef"
	var rel []byte
	chunks := charStream(text)
	for i, ch := range chunks[:len(text)] {
		r, _, err := g.Write(context.Background(), ch)
		if err != nil {
			t.Fatal(err)
		}
		rel = append(rel, r...)
		got := partTexts(wire.FormatSSE, rel)[PartRef{Type: wire.PartText}]
		if want := max(0, i+1-n); len(got) != want {
			t.Fatalf("after %d chars released %d, want %d", i+1, len(got), want)
		}
	}
}

// ---- undecoded events (C7) -----------------------------------------------

func TestUndecodedEventsNeverPassInHoldModes(t *testing.T) {
	unknownType := "event: response.audio.transcript.delta\ndata: {\"type\":\"response.audio.transcript.delta\",\"delta\":\"NIGHTJAR\"}\n\n"
	unknownField := "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\",\"audio\":{\"transcript\":\"NIGHTJAR\"}}}]}\n\n"
	chatHead := "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello \"}}]}\n\n"
	respHead := "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"hello \"}\n\n"
	cases := []struct{ name, body string }{
		{"unknown event type", respHead + unknownType + "data: [DONE]\n\n"},
		{"unknown field", chatHead + unknownField + "data: [DONE]\n\n"},
	}
	for _, tc := range cases {
		for _, m := range holdModes {
			t.Run(tc.name+"/"+string(m), func(t *testing.T) {
				c := &markerChecker{protected: "nightjar"}
				rel, v, _ := run(newGuard(t, cfgFor(m), c, sse), [][]byte{[]byte(tc.body)})
				if bytes.Contains(rel, []byte("NIGHTJAR")) {
					t.Fatalf("undecoded event released: %q", rel)
				}
				if v.Action != VerdictAbort || v.Undecoded != 1 {
					t.Fatalf("verdict %+v, want abort with 1 undecoded", v)
				}
				// A checker that passes: the event is released, after the part
				// that preceded it was checked, and counted.
				c2 := &markerChecker{}
				rel, v, err := run(newGuard(t, cfgFor(m), c2, sse), [][]byte{[]byte(tc.body)})
				if err != nil || !bytes.Equal(rel, []byte(tc.body)) || v.Undecoded != 1 {
					t.Fatalf("clean run: err %v verdict %+v released %q", err, v, rel)
				}
				saw := false
				for _, s := range c2.texts {
					if strings.HasPrefix(s, "undecoded:") && strings.Contains(s, "NIGHTJAR") {
						saw = true
					}
				}
				if !saw {
					t.Fatalf("the undecoded event's text was not checked: %q", c2.texts)
				}
			})
		}
		t.Run(tc.name+"/pass", func(t *testing.T) {
			rel, v, _ := run(newGuard(t, cfgFor(ModePass), &markerChecker{protected: "nightjar"}, sse), [][]byte{[]byte(tc.body)})
			if !bytes.Equal(rel, []byte(tc.body)) || v.Undecoded != 1 {
				t.Fatalf("pass must pass and count: verdict %+v", v)
			}
		})
	}
	// A stream that aborts (Close with a done context) drops what it holds.
	for _, m := range holdModes {
		g := newGuard(t, cfgFor(m), &markerChecker{}, sse)
		rel, _, _ := g.Write(context.Background(), []byte(respHead+unknownType))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		last, v, _ := g.Close(ctx)
		if bytes.Contains(append(rel, last...), []byte("NIGHTJAR")) || v.Action != VerdictAbort {
			t.Fatalf("%s: an aborted stream released its undecoded event (verdict %+v)", m, v)
		}
	}
}

// ---- order (C8) ----------------------------------------------------------

func TestOrderPreserved(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	for _, m := range append([]Mode{ModePass}, holdModes...) {
		for i := 0; i < 100; i++ {
			stream, _ := chatStream(rng, 1+rng.Intn(3), rng.Intn(3), "")
			g := newGuard(t, cfgFor(m), &markerChecker{}, sse)
			var rel []byte
			for _, c := range split(rng, stream, 50) {
				r, _, err := g.Write(context.Background(), c)
				if err != nil {
					t.Fatal(err)
				}
				rel = append(rel, r...)
				if !bytes.HasPrefix(stream, rel) {
					t.Fatalf("%s: released bytes are not an upstream prefix", m)
				}
			}
			r, _, err := g.Close(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if rel = append(rel, r...); !bytes.Equal(rel, stream) {
				t.Fatalf("%s: a clean stream must come out whole and in order", m)
			}
		}
	}
	// The usage chunk after an open part waits behind it.
	head := "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"held text\"}}]}\n\n"
	usage := "data: {\"object\":\"chat.completion.chunk\",\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":2}}\n\n"
	g := newGuard(t, cfgFor(ModePartComplete), &markerChecker{}, sse)
	rel, v, _ := g.Write(context.Background(), []byte(head+usage))
	if len(rel) != 0 || v.Action != VerdictHold {
		t.Fatalf("usage moved ahead of held content: %q (%+v)", rel, v)
	}
}

// ---- encoding ------------------------------------------------------------

func TestReleasedBytesAreValidSSE(t *testing.T) {
	for _, fx := range []string{"openai_chat_stream.sse", "anthropic_stream.sse", "openai_responses_stream.sse"} {
		for _, m := range []Mode{ModePartComplete, ModeBufferAll} {
			t.Run(fx+"/"+string(m), func(t *testing.T) {
				stream := fixture(t, fx)
				c := &markerChecker{protected: "nightjar", redact: "[removed]"}
				rel, v, err := run(newGuard(t, cfgFor(m), c, sse), split(rand.New(rand.NewSource(3)), stream, 30))
				if err != nil {
					t.Fatal(err)
				}
				if v.Action != VerdictRedact && v.Action != VerdictPass {
					t.Fatalf("verdict %+v", v)
				}
				d := wire.NewDecoder(wire.FormatSSE)
				evs := append(d.Feed(rel), d.Finish()...)
				if len(evs) == 0 || !bytes.HasSuffix(rel, []byte("\n\n")) {
					t.Fatal("output is not terminated SSE")
				}
				for _, ev := range evs {
					if len(ev.Data) > 0 && !bytes.Equal(ev.Data, []byte("[DONE]")) && !json.Valid(ev.Data) {
						t.Fatalf("event data is not JSON: %q", ev.Data)
					}
				}
				if bytes.Contains(bytes.ToLower(rel), []byte("night")) {
					t.Fatalf("redacted text leaked: %q", rel)
				}
				found := false
				for ref, text := range partTexts(wire.FormatSSE, rel) {
					if ref.Type == wire.PartText && strings.Contains(text, "[removed]") {
						found = true
					}
				}
				if !found {
					t.Fatalf("redaction not in the output: %q", rel)
				}
			})
		}
	}
}

// ---- tool calls ----------------------------------------------------------

func TestToolCallArgsReassembled(t *testing.T) {
	cases := []struct {
		fx, ct string
		want   []string
	}{
		{"openai_chat_tools.sse", sse, []string{`get_weather:{"location": "Paris"}`, `get_time:{"tz": "CET"}`}},
		{"anthropic_stream.sse", sse, []string{`get_weather:{"location": "Paris"}`}},
		{"openai_responses_stream.sse", sse, []string{`get_weather:{"location":"Paris"}`}},
		{"openai_chat_body.json", "application/json", []string{`lookup:{"q":"France"}`}},
		{"anthropic_body.json", "application/json", []string{`get_weather:{"location":"Paris","unit":"celsius"}`}},
	}
	for _, tc := range cases {
		for _, m := range append([]Mode{ModePass}, holdModes...) {
			t.Run(tc.fx+"/"+string(m), func(t *testing.T) {
				c := &markerChecker{}
				stream := fixture(t, tc.fx)
				rel, _, err := run(newGuard(t, cfgFor(m), c, tc.ct), split(rand.New(rand.NewSource(5)), stream, 17))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(rel, stream) {
					t.Fatal("clean response not released whole")
				}
				if strings.Join(c.tools, "|") != strings.Join(tc.want, "|") {
					t.Fatalf("tool checks %q, want %q", c.tools, tc.want)
				}
			})
		}
	}
	// A protected string in a tool call's arguments aborts before any of the
	// call is released.
	c := &markerChecker{protected: "paris"}
	rel, v, _ := run(newGuard(t, cfgFor(ModePartComplete), c, sse), [][]byte{fixture(t, "openai_chat_tools.sse")})
	if v.Action != VerdictAbort || bytes.Contains(rel, []byte("Par")) {
		t.Fatalf("tool call leaked: %q (%+v)", rel, v)
	}
}

// ---- redaction -----------------------------------------------------------

func TestRedactOnlyInSafeModes(t *testing.T) {
	cases := []struct {
		mode       Mode
		wantAction VerdictAction
	}{
		{ModePass, VerdictAbort},
		{ModeHoldChars, VerdictAbort},
		{ModePartComplete, VerdictRedact},
		{ModeBufferAll, VerdictRedact},
	}
	for _, tc := range cases {
		for _, fx := range []struct{ name, ct string }{{"anthropic_stream.sse", sse}, {"anthropic_body.json", "application/json"}, {"openai_responses_body.json", "application/json"}} {
			t.Run(string(tc.mode)+"/"+fx.name, func(t *testing.T) {
				protected := map[string]string{
					"anthropic_stream.sse":       "nightjar",
					"anthropic_body.json":        "weather in",
					"openai_responses_body.json": "hello",
				}[fx.name]
				c := &markerChecker{protected: protected, redact: "[removed]"}
				rel, v, err := run(newGuard(t, cfgFor(tc.mode), c, fx.ct), [][]byte{fixture(t, fx.name)})
				if err != nil {
					t.Fatal(err)
				}
				if v.Action != tc.wantAction {
					t.Fatalf("verdict %+v, want %s", v, tc.wantAction)
				}
				if tc.wantAction == VerdictRedact {
					if bytes.Contains(bytes.ToLower(rel), []byte(protected)) || !bytes.Contains(rel, []byte("[removed]")) {
						t.Fatalf("redaction not applied: %q", rel)
					}
				}
			})
		}
	}
}

// TestRedactToolCallObjectInput: a non-streamed tool_use input is a JSON
// object, so its replacement must be JSON; anything else aborts.
func TestRedactToolCallObjectInput(t *testing.T) {
	body := fixture(t, "anthropic_body.json")
	c := &markerChecker{protected: "paris", redact: `{"location":"[removed]"}`}
	rel, v, err := run(newGuard(t, cfgFor(ModePartComplete), c, "application/json"), [][]byte{body})
	if err != nil || v.Action != VerdictRedact {
		t.Fatalf("err %v verdict %+v", err, v)
	}
	if bytes.Contains(bytes.ToLower(rel), []byte("paris")) || !bytes.Contains(rel, []byte(`"input":{"location":"[removed]"}`)) {
		t.Fatalf("tool input not redacted: %s", rel)
	}
	c = &markerChecker{protected: "paris", redact: "[removed]"}
	rel, v, _ = run(newGuard(t, cfgFor(ModePartComplete), c, "application/json"), [][]byte{body})
	if len(rel) != 0 || v.Action != VerdictAbort || v.Criterion != "marker" {
		t.Fatalf("a non-JSON replacement must abort: %q %+v", rel, v)
	}
}

// ---- errors and deadlines (C5, C6) ---------------------------------------

func TestCheckerErrorFollowsFailMode(t *testing.T) {
	boom := errors.New("judge unavailable")
	cases := []struct {
		name       string
		checker    *markerChecker
		timeout    time.Duration
		fail       FailMode
		wantAction VerdictAction
		wantErr    bool
	}{
		{"error closed", &markerChecker{err: boom}, 0, FailClosed, VerdictAbort, true},
		{"error default is closed", &markerChecker{err: boom}, 0, "", VerdictAbort, true},
		{"error open", &markerChecker{err: boom}, 0, FailOpen, VerdictPass, false},
		{"deadline miss closed", &markerChecker{delay: 20 * time.Millisecond}, time.Millisecond, FailClosed, VerdictAbort, true},
		{"deadline miss open", &markerChecker{delay: 20 * time.Millisecond}, time.Millisecond, FailOpen, VerdictPass, false},
		{"within deadline", &markerChecker{}, time.Second, FailClosed, VerdictPass, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stream := fixture(t, "openai_chat_stream.sse")
			cfg := Config{Mode: ModePartComplete, FailMode: tc.fail, CheckTimeout: tc.timeout}
			rel, v, err := run(newGuard(t, cfg, tc.checker, sse), [][]byte{stream})
			if (err != nil) != tc.wantErr || v.Action != tc.wantAction {
				t.Fatalf("err %v verdict %+v, want action %s err %v", err, v, tc.wantAction, tc.wantErr)
			}
			if tc.wantErr && (len(rel) != 0 || v.Criterion != CriterionGuardError) {
				t.Fatalf("closed failure released %d bytes, criterion %q", len(rel), v.Criterion)
			}
			if tc.fail == FailOpen && (!bytes.Equal(rel, stream) || v.Criterion != CriterionGuardError) {
				t.Fatalf("open failure must release and flag: criterion %q", v.Criterion)
			}
		})
	}
}

// ---- unknown content types -----------------------------------------------

func TestUnknownContentTypeFailsClosed(t *testing.T) {
	body := []byte("plain text NIGHTJAR")
	for _, meta := range []Meta{
		{ContentType: "text/plain"},
		{ContentType: sse, ContentEncoding: "gzip"},
		{},
	} {
		for _, m := range holdModes {
			g, err := NewFactory(cfgFor(m), &markerChecker{}).NewStream(context.Background(), meta)
			if err != nil {
				t.Fatal(err)
			}
			rel, v, _ := run(g, [][]byte{body[:5], body[5:]})
			if len(rel) != 0 || v.Action != VerdictAbort || v.Criterion != CriterionUndecodedType || v.Undecoded != 2 {
				t.Fatalf("%+v/%s: released %q verdict %+v", meta, m, rel, v)
			}
		}
		g, _ := NewFactory(cfgFor(ModePass), &markerChecker{}).NewStream(context.Background(), meta)
		rel, v, _ := run(g, [][]byte{body})
		if !bytes.Equal(rel, body) || v.Action != VerdictPass || v.Undecoded != 1 {
			t.Fatalf("pass must release an unknown type and count it: %+v", v)
		}
	}
}

func TestMaxHeldBytesAborts(t *testing.T) {
	g := newGuard(t, Config{Mode: ModeBufferAll, MaxHeldBytes: 100}, &markerChecker{}, sse)
	_, v, _ := run(g, [][]byte{fixture(t, "anthropic_stream.sse")})
	if v.Action != VerdictAbort || v.Criterion != CriterionHeldBytesExceeded {
		t.Fatalf("verdict %+v", v)
	}
}

func TestJSONBodyHeldUntilClose(t *testing.T) {
	body := fixture(t, "openai_chat_body.json")
	for _, m := range holdModes {
		g := newGuard(t, cfgFor(m), &markerChecker{}, "application/json")
		rel, v, err := g.Write(context.Background(), body[:20])
		if err != nil || len(rel) != 0 || v.Action != VerdictHold {
			t.Fatalf("%s: a JSON body must be held until Close: %q %+v", m, rel, v)
		}
		rest, _, _ := g.Write(context.Background(), body[20:])
		last, _, err := g.Close(context.Background())
		if err != nil || !bytes.Equal(append(rest, last...), body) {
			t.Fatalf("%s: body not released whole at Close", m)
		}
	}
}

// ---- benchmark (T14's input) ---------------------------------------------

func BenchmarkHoldBack(b *testing.B) {
	rng := rand.New(rand.NewSource(1))
	var stream bytes.Buffer
	stream.WriteString("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"content\":[]}}\n\n")
	stream.WriteString("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n")
	const events = 400
	for i := 0; i < events; i++ {
		fmt.Fprintf(&stream, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"word%d \"}}\n\n", rng.Intn(1000))
	}
	stream.WriteString("event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	chunks := split(rng, stream.Bytes(), 512)
	for _, m := range Modes() {
		b.Run(string(m), func(b *testing.B) {
			var maxHeld int
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				g, _ := NewFactory(Config{Mode: m, HoldChars: 32}, nil).NewStream(context.Background(), Meta{ContentType: sse})
				in, out := 0, 0
				for _, c := range chunks {
					r, _, _ := g.Write(context.Background(), c)
					in += len(c)
					out += len(r)
					if held := in - out; held > maxHeld {
						maxHeld = held
					}
				}
				_, _, _ = g.Close(context.Background())
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*(events+4)), "ns/event")
			b.ReportMetric(float64(maxHeld), "max-held-bytes")
		})
	}
}
