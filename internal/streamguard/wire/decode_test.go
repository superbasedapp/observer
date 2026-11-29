package wire

import (
	"bytes"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the decoder golden files")

// goldenFixtures are the decoder fixtures: hand-built, anonymized bodies in
// the vendors' documented wire shapes (ids, signatures and URLs are
// placeholders; no environment data), covering reasoning, refusal, tool
// calls, citations and logprobs.
var goldenFixtures = []struct {
	file   string
	format Format
	wire   string
}{
	{"openai_chat_stream.sse", FormatSSE, WireOpenAIChat},
	{"openai_chat_tools.sse", FormatSSE, WireOpenAIChat},
	// An OpenAI-compatible server that omits the tool calls' "index"
	// (review W1R-32): three calls, told apart by id and by name.
	{"openai_chat_tools_noindex.sse", FormatSSE, WireOpenAIChat},
	{"openai_chat_refusal_logprobs.sse", FormatSSE, WireOpenAIChat},
	{"openai_chat_body.json", FormatJSON, WireOpenAIChat},
	{"openai_responses_stream.sse", FormatSSE, WireOpenAIResponses},
	{"openai_responses_body.json", FormatJSON, WireOpenAIResponses},
	{"anthropic_stream.sse", FormatSSE, WireAnthropicMessages},
	{"anthropic_citations.sse", FormatSSE, WireAnthropicMessages},
	{"anthropic_body.json", FormatJSON, WireAnthropicMessages},
	// Realtime sessions' server events, one compacted event per line (lane
	// W3-REALTIME): the beta spellings with audio, its transcript and a
	// function call; the GA spellings with a text response and the client's
	// own input echoed.
	{"openai_realtime_beta.jsonl", FormatRealtime, WireOpenAIRealtime},
	{"openai_realtime_ga.jsonl", FormatRealtime, WireOpenAIRealtime},
}

// decodeAll feeds body in the given chunk sizes and returns every event.
func decodeAll(f Format, body []byte, sizes func() int) (*Decoder, []Event) {
	d := NewDecoder(f)
	var evs []Event
	for len(body) > 0 {
		n := sizes()
		if n > len(body) {
			n = len(body)
		}
		evs = append(evs, d.Feed(body[:n])...)
		body = body[n:]
	}
	evs = append(evs, d.Finish()...)
	return d, evs
}

// render writes events and the parts they build as a stable text.
func render(evs []Event) string {
	var b strings.Builder
	parts := map[PartRef]string{}
	names := map[PartRef]string{}
	var order []PartRef
	for i, ev := range evs {
		fmt.Fprintf(&b, "#%d %s", i, ev.Class)
		if ev.Name != "" {
			fmt.Fprintf(&b, " event=%s", ev.Name)
		}
		if ev.DoneAll {
			b.WriteString(" done_all")
		}
		if len(ev.DoneChoice) > 0 {
			fmt.Fprintf(&b, " done_choice=%v", ev.DoneChoice)
		}
		if ev.Why != "" {
			fmt.Fprintf(&b, " why=%q", ev.Why)
		}
		b.WriteByte('\n')
		for _, d := range ev.Deltas {
			if _, ok := parts[d.Ref]; !ok {
				if _, ok := names[d.Ref]; !ok {
					order = append(order, d.Ref)
				}
			}
			flags := ""
			if d.Snapshot {
				flags += " snapshot"
			}
			if d.Done {
				flags += " done"
			}
			if d.Path != nil {
				flags += fmt.Sprintf(" path=%v", d.Path)
			}
			if d.Name != "" {
				flags += fmt.Sprintf(" name=%q", d.Name)
				names[d.Ref] = d.Name
			}
			fmt.Fprintf(&b, "    %s(%d,%d) %q%s\n", d.Ref.Type, d.Ref.Choice, d.Ref.Index, d.Text, flags)
			if d.Snapshot {
				parts[d.Ref] = d.Text
			} else {
				parts[d.Ref] += d.Text
			}
		}
	}
	b.WriteString("parts:\n")
	for _, r := range order {
		fmt.Fprintf(&b, "  %s(%d,%d) name=%q text=%q\n", r.Type, r.Choice, r.Index, names[r], parts[r])
	}
	return b.String()
}

func TestDecoderGolden(t *testing.T) {
	for _, fx := range goldenFixtures {
		t.Run(fx.file, func(t *testing.T) {
			body, err := os.ReadFile(filepath.Join("testdata", fx.file))
			if err != nil {
				t.Fatal(err)
			}
			d, evs := decodeAll(fx.format, body, func() int { return len(body) })
			if d.Wire() != fx.wire {
				t.Fatalf("wire = %q, want %q", d.Wire(), fx.wire)
			}
			got := render(evs)
			golden := filepath.Join("testdata", fx.file+".golden")
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("%v (run with -update)", err)
			}
			if got != string(want) {
				t.Fatalf("decode differs from %s:\n%s", golden, got)
			}
			// The raw bytes of the events are the body, in order, byte for byte.
			var raw []byte
			for _, ev := range evs {
				raw = append(raw, ev.Raw...)
			}
			if !bytes.Equal(raw, body) {
				t.Fatal("events' raw bytes do not reassemble the body")
			}
		})
	}
}

// TestDecoderChunkingInvariant decodes every SSE fixture in random chunk
// sizes and wants the same events as one whole read.
func TestDecoderChunkingInvariant(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for _, fx := range goldenFixtures {
		body, err := os.ReadFile(filepath.Join("testdata", fx.file))
		if err != nil {
			t.Fatal(err)
		}
		_, whole := decodeAll(fx.format, body, func() int { return len(body) })
		want := render(whole)
		for i := 0; i < 50; i++ {
			_, evs := decodeAll(fx.format, body, func() int { return 1 + rng.Intn(40) })
			if got := render(evs); got != want {
				t.Fatalf("%s: chunked decode differs:\n%s\nwant:\n%s", fx.file, got, want)
			}
		}
	}
}

// TestUndecodedClassification is one row per undecoded rule.
func TestUndecodedClassification(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"unknown chat field with text", `data: {"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"x","audio":{"transcript":"hi"}}}]}` + "\n\n"},
		{"chat logprobs with tokens", `data: {"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"x"},"logprobs":{"content":[{"token":"x"}]}}]}` + "\n\n"},
		{"non-JSON data", "data: hello\n\n"},
		{"unknown wire", `data: {"candidates":[{"content":{"parts":[{"text":"hi"}]}}]}` + "\n\n"},
		{"unknown anthropic event", "event: message_start\n" + `data: {"type":"message_start","message":{"content":[]}}` + "\n\nevent: content_block_rewind\n" + `data: {"type":"content_block_rewind","index":0}` + "\n\n"},
		{"unknown responses event", `data: {"type":"response.created","response":{"output":[]}}` + "\n\n" + `data: {"type":"response.audio.transcript.delta","delta":"hi"}` + "\n\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, evs := decodeAll(FormatSSE, []byte(tc.body), func() int { return 1 << 20 })
			last := evs[len(evs)-1]
			if last.Class != ClassUndecoded {
				t.Fatalf("class = %s, want undecoded (%s)", last.Class, render(evs))
			}
		})
	}
}

// TestNumericUnknownFieldIsNotContent: a field the decoder does not model
// but that holds only numbers cannot carry content.
func TestNumericUnknownFieldIsNotContent(t *testing.T) {
	body := `data: {"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"x"}}],"new_counter":{"a":1,"b":[2,3],"c":null,"d":true}}` + "\n\n"
	_, evs := decodeAll(FormatSSE, []byte(body), func() int { return 1 << 20 })
	if evs[0].Class != ClassContent {
		t.Fatalf("class = %s, want content", evs[0].Class)
	}
}

func TestFormatFor(t *testing.T) {
	cases := map[string]Format{
		"text/event-stream":                FormatSSE,
		"text/event-stream; charset=utf-8": FormatSSE,
		"application/json":                 FormatJSON,
		"Application/JSON; charset=utf-8":  FormatJSON,
		"application/problem+json":         FormatJSON,
		"text/plain":                       FormatUnknown,
		"":                                 FormatUnknown,
		// The gateway-internal realtime events type (lane W3-REALTIME).
		RealtimeEventsContentType:                     FormatRealtime,
		RealtimeEventsContentType + "; charset=utf-8": FormatRealtime,
		"Application/X-SuperBased-Realtime-Events":    FormatRealtime,
		"application/x-superbased-realtime-events+x":  FormatUnknown,
	}
	for ct, want := range cases {
		if got := FormatFor(ct); got != want {
			t.Errorf("FormatFor(%q) = %v, want %v", ct, got, want)
		}
	}
}

func TestReencodeKeepsSSEFraming(t *testing.T) {
	ev := Event{Name: "content_block_delta", Data: []byte(`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"<secret>"}}`)}
	out, err := Reencode(ev, []Patch{{Path: path("delta", "text"), Value: "[redacted & <ok>]"}})
	if err != nil {
		t.Fatal(err)
	}
	want := "event: content_block_delta\ndata: {\"delta\":{\"text\":\"[redacted & <ok>]\",\"type\":\"text_delta\"},\"index\":1,\"type\":\"content_block_delta\"}\n\n"
	if string(out) != want {
		t.Fatalf("got %q\nwant %q", out, want)
	}
}

func TestTextFeedJSONEscapesAndSplits(t *testing.T) {
	body := []byte(`{"a":"NIGHT\u004aAR","b":"caf\u00e9 \ud83d\ude00 x\"y"}`)
	for split := 1; split < len(body); split++ {
		f := NewTextFeed(FormatUnknown)
		got := map[string]*strings.Builder{}
		var done []string
		cur := &strings.Builder{}
		emit := func(key, text string, end bool) {
			if got[key] == nil {
				got[key] = &strings.Builder{}
			}
			cur.WriteString(text)
			if end {
				done = append(done, cur.String())
				cur = &strings.Builder{}
			}
		}
		f.Feed(body[:split], emit)
		f.Feed(body[split:], emit)
		want := []string{"a", "NIGHTJAR", "b", "café 😀 x\"y"}
		if strings.Join(done, "|") != strings.Join(want, "|") {
			t.Fatalf("split %d: got %q want %q", split, done, want)
		}
	}
}

func TestTextFeedSSEPartsAreRuns(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "anthropic_stream.sse"))
	if err != nil {
		t.Fatal(err)
	}
	f := NewTextFeed(FormatUnknown)
	runs := map[string]string{}
	for i := 0; i < len(body); i += 7 {
		end := min(i+7, len(body))
		f.Feed(body[i:end], func(key, text string, _ bool) { runs[key] += text })
	}
	var all []string
	for k, v := range runs {
		if strings.HasPrefix(k, "part:") {
			all = append(all, v)
		}
	}
	sort.Strings(all)
	joined := strings.Join(all, "|")
	if !strings.Contains(joined, "It is a NIGHTJAR.") {
		t.Fatalf("text part not reassembled: %q", joined)
	}
}

// TestTextFeedStopsPastItsBound: an SSE event longer than
// MaxTextFeedPending stops the decoded view (the caller's raw scan stays).
func TestTextFeedStopsPastItsBound(t *testing.T) {
	f := NewTextFeed(FormatUnknown)
	emitted := 0
	emit := func(string, string, bool) { emitted++ }
	f.Feed([]byte("data: {\"x\":\""), emit)
	f.Feed(bytes.Repeat([]byte("a"), MaxTextFeedPending), emit)
	if !f.Off() {
		t.Fatal("feed still holding past its bound")
	}
	f.Feed([]byte("\"}\n\n"), emit)
	if emitted != 0 {
		t.Fatalf("an off feed emitted %d runs", emitted)
	}
}
