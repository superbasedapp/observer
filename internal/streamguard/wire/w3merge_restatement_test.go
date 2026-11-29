package wire_test

import (
	"context"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/streamguard/engine"
	"github.com/marmutapp/superbased-observer/internal/streamguard/wire"
)

// w3merge_restatement_test.go is the W3 merge's test of MP-RT-3 (lead ruling
// on REALTIME Q4, a security fix to the W1-SGUARD wire decoders): on every SSE
// wire, a final or .done event whose text differs from the text the part's
// deltas carried never replaces that text. Before the fix the guard engine
// took such a snapshot as the part's whole text, checked only it, and then
// released the earlier deltas under that check, so a hostile upstream could
// stream text no check saw and restate the part as something harmless.

// sseEvent frames one SSE event.
func sseEvent(name, data string) string {
	if name == "" {
		return "data: " + data + "\n\n"
	}
	return "event: " + name + "\ndata: " + data + "\n\n"
}

// w3mRestatementStreams are, per SSE wire, the deltas "the ev" + "il plan"
// (the checker blocks "evil") followed by a final event restating the part as
// "a fine plan".
var w3mRestatementStreams = []struct {
	wire   string
	events []string
}{
	{
		wire: "OpenAI Responses",
		events: []string{
			sseEvent("response.output_text.delta", `{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"the ev"}`),
			sseEvent("response.output_text.delta", `{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"il plan"}`),
			sseEvent("response.output_text.done", `{"type":"response.output_text.done","output_index":0,"content_index":0,"text":"a fine plan"}`),
		},
	},
	{
		wire: "OpenAI chat completions",
		events: []string{
			sseEvent("", `{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"the ev"}}]}`),
			sseEvent("", `{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"il plan"}}]}`),
			sseEvent("", `{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"a fine plan"},"finish_reason":"stop"}]}`),
			sseEvent("", `[DONE]`),
		},
	},
	{
		wire: "Anthropic messages",
		events: []string{
			sseEvent("message_start", `{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","content":[],"model":"x"}}`),
			sseEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`),
			sseEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"the ev"}}`),
			sseEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"il plan"}}`),
			sseEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"a fine plan"}}`),
			sseEvent("content_block_stop", `{"type":"content_block_stop","index":0}`),
			sseEvent("message_stop", `{"type":"message_stop"}`),
		},
	},
}

// TestRestatementNeverReplacesCheckedText: one row per SSE wire, under every
// holding mode. The stream aborts and releases none of the deltas' text: the
// restatement never stands in for what the deltas carried.
func TestRestatementNeverReplacesCheckedText(t *testing.T) {
	for _, s := range w3mRestatementStreams {
		for _, mode := range []engine.Mode{engine.ModeHoldChars, engine.ModePartComplete, engine.ModeBufferAll} {
			t.Run(s.wire+"/"+string(mode), func(t *testing.T) {
				ck := &transcriptChecker{marker: "evil"}
				g, err := engine.NewFactory(engine.Config{Mode: mode, HoldChars: 4}, ck).
					NewStream(context.Background(), engine.Meta{ContentType: "text/event-stream", Streaming: true, StatusCode: 200})
				if err != nil {
					t.Fatal(err)
				}
				ctx := context.Background()
				var released []byte
				aborted := false
				for _, e := range s.events {
					rel, v, _ := g.Write(ctx, []byte(e))
					released = append(released, rel...)
					aborted = aborted || v.Action == engine.VerdictAbort
				}
				rel, v, _ := g.Close(ctx)
				released = append(released, rel...)
				aborted = aborted || v.Action == engine.VerdictAbort
				if !aborted {
					t.Fatalf("the stream passed; checks %q", ck.texts)
				}
				if strings.Contains(string(released), "il plan") {
					t.Fatalf("released the deltas' unchecked text: %q", released)
				}
			})
		}
	}
}

// TestDifferingResponsesDoneIsUndecoded pins the decoder's side on the one
// SSE wire that streams snapshots (OpenAI Responses): a .done restating the
// deltas' text exactly stays a content snapshot, one that differs is
// undecoded.
func TestDifferingResponsesDoneIsUndecoded(t *testing.T) {
	for _, c := range []struct {
		done      string
		wantClass wire.Class
	}{
		{"the evil plan", wire.ClassContent},
		{"a fine plan", wire.ClassUndecoded},
	} {
		d := wire.NewDecoder(wire.FormatSSE)
		var evs []wire.Event
		for _, e := range w3mRestatementStreams[0].events[:2] {
			evs = append(evs, d.Feed([]byte(e))...)
		}
		evs = append(evs, d.Feed([]byte(sseEvent("response.output_text.done",
			`{"type":"response.output_text.done","output_index":0,"content_index":0,"text":"`+c.done+`"}`)))...)
		evs = append(evs, d.Finish()...)
		last := evs[len(evs)-1]
		if last.Class != c.wantClass {
			t.Fatalf("done %q: class %v (%s), want %v", c.done, last.Class, last.Why, c.wantClass)
		}
		if c.wantClass == wire.ClassContent && (len(last.Deltas) != 1 || !last.Deltas[0].Snapshot) {
			t.Fatalf("an equal restatement is not a snapshot: %+v", last.Deltas)
		}
	}
}
