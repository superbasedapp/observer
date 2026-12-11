package engine

import (
	"bytes"
	"context"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/streamguard/wire"
)

// E2E-14: a holding mode keeps a stream's lead (the framing before any
// content) until the first content-bearing event may go out, so a block on
// the first content part leaves nothing released and the relay can still
// refuse it.

// leadPreamble is a Responses stream's lead: framing only.
const leadPreamble = "event: response.created\n" +
	`data: {"type":"response.created","sequence_number":0,"response":{"id":"r","object":"response","status":"in_progress","model":"m","output":[]}}` + "\n\n" +
	"event: response.output_item.added\n" +
	`data: {"type":"response.output_item.added","sequence_number":1,"output_index":0,"item":{"id":"i","type":"message","status":"in_progress","role":"assistant","content":[]}}` + "\n\n"

// leadPart is one complete output_text part carrying text.
func leadPart(text string) string {
	return "event: response.output_text.delta\n" +
		`data: {"type":"response.output_text.delta","sequence_number":2,"item_id":"i","output_index":0,"content_index":0,"delta":"` + text + `"}` + "\n\n" +
		"event: response.output_text.done\n" +
		`data: {"type":"response.output_text.done","sequence_number":3,"item_id":"i","output_index":0,"content_index":0,"text":"` + text + `"}` + "\n\n"
}

const leadEnd = "event: response.completed\n" +
	`data: {"type":"response.completed","sequence_number":9,"response":{"id":"r","object":"response","status":"completed","model":"m","output":[]}}` + "\n\n"

// leadSearch is a Responses stream's lead before a hosted web search's
// answer: the preamble, then the web_search_call item through its done event
// (its query and sources included).
var leadSearch = leadPreamble +
	"event: response.output_item.added\n" +
	`data: {"type":"response.output_item.added","sequence_number":2,"output_index":1,"item":{"id":"ws_68a1","type":"web_search_call","status":"in_progress"}}` + "\n\n" +
	"event: response.web_search_call.in_progress\n" +
	`data: {"type":"response.web_search_call.in_progress","sequence_number":3,"output_index":1,"item_id":"ws_68a1"}` + "\n\n" +
	"event: response.web_search_call.searching\n" +
	`data: {"type":"response.web_search_call.searching","sequence_number":4,"output_index":1,"item_id":"ws_68a1"}` + "\n\n" +
	"event: response.web_search_call.completed\n" +
	`data: {"type":"response.web_search_call.completed","sequence_number":5,"output_index":1,"item_id":"ws_68a1"}` + "\n\n" +
	"event: response.output_item.done\n" +
	`data: {"type":"response.output_item.done","sequence_number":6,"output_index":1,"item":{"id":"ws_68a1","type":"web_search_call","status":"completed","action":{"type":"search","query":"weather in Paris today","sources":[{"type":"url","url":"https://example.com/paris"}]}}}` + "\n\n"

// TestLeadUnknownTextCounts: an undecoded event with a text field the wire
// does not name is content (C7): once its own text passed, the lead goes out
// with it.
func TestLeadUnknownTextCounts(t *testing.T) {
	unknown := "event: response.audio.transcript.delta\n" +
		`data: {"type":"response.audio.transcript.delta","sequence_number":2,"item_id":"i","delta":"hello there"}` + "\n\n"
	for _, m := range []Mode{ModeHoldChars, ModePartComplete} {
		t.Run(string(m), func(t *testing.T) {
			g := newGuard(t, cfgFor(m), &markerChecker{protected: "SECRET"}, sse)
			rel, v, err := g.Write(context.Background(), []byte(leadPreamble+unknown))
			if err != nil || v.Action == VerdictAbort {
				t.Fatalf("%v %+v", err, v)
			}
			if string(rel) != leadPreamble+unknown {
				t.Fatalf("released %q, want the lead with the checked undecoded event", rel)
			}
		})
	}
}

// TestLeadHeldRows pins leadHeld, one row per body format: only an event
// stream holds its lead.
func TestLeadHeldRows(t *testing.T) {
	cases := []struct {
		format wire.Format
		want   bool
	}{
		{wire.FormatSSE, true},
		{wire.FormatJSON, false},
		{wire.FormatRealtime, false},
		{wire.FormatUnknown, false},
	}
	for _, c := range cases {
		if got := leadHeld[c.format]; got != c.want {
			t.Errorf("leadHeld[%v] = %v, want %v", c.format, got, c.want)
		}
	}
}

// TestLeadWaitsForFirstContent: per mode, what the lead's Write releases,
// and what a block on the first part leaves released.
func TestLeadWaitsForFirstContent(t *testing.T) {
	ctx := context.Background()
	for _, m := range Modes() {
		t.Run(string(m), func(t *testing.T) {
			// The lead alone: a holding mode releases nothing of it; pass
			// releases it as it came.
			g := newGuard(t, cfgFor(m), &markerChecker{protected: "SECRET"}, sse)
			rel, _, err := g.Write(ctx, []byte(leadPreamble))
			if err != nil {
				t.Fatal(err)
			}
			if m == ModePass {
				if string(rel) != leadPreamble {
					t.Fatalf("pass released %q, want the lead as it came", rel)
				}
			} else if len(rel) != 0 {
				t.Fatalf("%s released the lead before any content: %q", m, rel)
			}
			// The first part is blocked: nothing at all was released in a
			// holding mode.
			_, v, _ := g.Write(ctx, []byte(leadPart("my SECRET")))
			if v.Action != VerdictAbort {
				t.Fatalf("verdict %+v, want an abort on the first part", v)
			}

			// A clean first part releases the lead with it, in order.
			g = newGuard(t, cfgFor(m), &markerChecker{protected: "SECRET"}, sse)
			out, v, err := run(g, [][]byte{[]byte(leadPreamble), []byte(leadPart("hello there, all good")), []byte(leadEnd)})
			if err != nil || v.Action == VerdictAbort {
				t.Fatalf("clean answer: %v %+v", err, v)
			}
			if want := leadPreamble + leadPart("hello there, all good") + leadEnd; string(out) != want {
				t.Fatalf("released %q\nwant %q", out, want)
			}
		})
	}
}

// TestLeadReleasedAtCloseWithNoContent: an answer with no content part at
// all still gets its framing, at Close.
func TestLeadReleasedAtCloseWithNoContent(t *testing.T) {
	for _, m := range holdModes {
		t.Run(string(m), func(t *testing.T) {
			g := newGuard(t, cfgFor(m), &markerChecker{protected: "SECRET"}, sse)
			out, v, err := run(g, [][]byte{[]byte(leadPreamble), []byte(leadEnd)})
			if err != nil || v.Action == VerdictAbort {
				t.Fatalf("%v %+v", err, v)
			}
			if !bytes.Equal(out, []byte(leadPreamble+leadEnd)) {
				t.Fatalf("released %q", out)
			}
		})
	}
}

// TestLeadWithoutTextIsNotContent: content events that carry no text yet (an
// empty content_block_start or content_part.added, a chat chunk naming the
// role, an empty leading thinking block) and a Responses keepalive are part
// of the lead, so a block on the first text still leaves nothing released.
func TestLeadWithoutTextIsNotContent(t *testing.T) {
	ev := func(name, data string) string {
		if name == "" {
			return "data: " + data + "\n\n"
		}
		return "event: " + name + "\ndata: " + data + "\n\n"
	}
	anthropicStart := ev("message_start", `{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","model":"m","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}}`) +
		ev("ping", `{"type":"ping"}`)
	rows := []struct {
		name  string
		lead  string
		block string
	}{
		{
			"anthropic empty text block start", anthropicStart +
				ev("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`),
			ev("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"my SECRET"}}`) +
				ev("content_block_stop", `{"type":"content_block_stop","index":0}`),
		},
		{
			"anthropic empty leading thinking block", anthropicStart +
				ev("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`) +
				ev("content_block_stop", `{"type":"content_block_stop","index":0}`) +
				ev("content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`),
			ev("content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"my SECRET"}}`) +
				ev("content_block_stop", `{"type":"content_block_stop","index":1}`),
		},
		{
			"chat role chunk", ev("", `{"id":"c","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}`),
			ev("", `{"id":"c","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"content":"my SECRET"},"finish_reason":null}]}`) +
				ev("", `{"id":"c","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		},
		// A Responses call with hosted web search, as the API streams it:
		// the web_search_call item (undecoded) and its progress events come
		// before the answer's message.
		{"responses hosted web search", leadSearch, leadPart("my SECRET")},
		// A message item labelled with its phase.
		{
			"responses message phase", leadPreamble +
				ev("response.output_item.added", `{"type":"response.output_item.added","sequence_number":2,"output_index":1,"item":{"id":"msg_2","type":"message","status":"in_progress","role":"assistant","phase":"final_answer","content":[]}}`),
			leadPart("my SECRET"),
		},
		{
			"responses keepalive", leadPreamble +
				ev("keepalive", `{"type":"keepalive","sequence_number":2}`),
			leadPart("my SECRET"),
		},
		{
			"responses empty content part and keepalive", leadPreamble +
				ev("response.content_part.added", `{"type":"response.content_part.added","sequence_number":2,"item_id":"i","output_index":0,"content_index":0,"part":{"type":"output_text","annotations":[],"text":""}}`) +
				ev("keepalive", `{"type":"keepalive","sequence_number":3}`),
			leadPart("my SECRET"),
		},
	}
	ctx := context.Background()
	for _, r := range rows {
		for _, m := range holdModes {
			t.Run(r.name+"/"+string(m), func(t *testing.T) {
				g := newGuard(t, cfgFor(m), &markerChecker{protected: "SECRET"}, sse)
				rel, _, err := g.Write(ctx, []byte(r.lead))
				if err != nil {
					t.Fatal(err)
				}
				if len(rel) != 0 {
					t.Fatalf("released the lead before any text: %q", rel)
				}
				rel, v, _ := g.Write(ctx, []byte(r.block))
				if v.Action != VerdictAbort {
					var last []byte
					last, v, _ = g.Close(ctx)
					rel = append(rel, last...)
				}
				if v.Action != VerdictAbort || len(rel) != 0 {
					t.Fatalf("verdict %+v released %q, want an abort with nothing released", v, rel)
				}
			})
		}
	}
}
