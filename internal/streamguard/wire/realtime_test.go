package wire

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// rtLine decodes one realtime event line (a newline appended) with a fresh
// decoder that has already seen `before`.
func rtLine(t *testing.T, before []string, line string) Event {
	t.Helper()
	d := NewDecoder(FormatRealtime)
	for _, b := range before {
		if evs := d.Feed([]byte(b + "\n")); len(evs) != 1 {
			t.Fatalf("setup line decoded to %d events", len(evs))
		}
	}
	evs := d.Feed([]byte(line + "\n"))
	if len(evs) != 1 {
		t.Fatalf("decoded %d events, want 1", len(evs))
	}
	return evs[0]
}

// rtDelta renders a delta compactly for the table below.
func rtDelta(d Delta) string {
	s := fmt.Sprintf("%s(%d,%d)%q", d.Ref.Type, d.Ref.Choice, d.Ref.Index, d.Text)
	if d.Snapshot {
		s += " snapshot"
	}
	if d.Done {
		s += " done"
	}
	if d.Path != nil {
		s += fmt.Sprintf(" path=%v", d.Path)
	}
	if d.Name != "" {
		s += " name=" + d.Name
	}
	return s
}

const (
	rtIdx    = `"response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":1`
	rtItem   = `{"type":"response.output_item.added","response_id":"resp_1","output_index":0,"item":{"id":"item_1","type":"message","role":"assistant","content":[]}}`
	rtAsstOK = `"item":{"id":"item_9","type":"message","role":"assistant","content":[{"type":"text","text":"old answer"}]}`
)

// TestRealtimeDecoderEvents is one case per row of the realtime event table
// and per undecoded rule (realtime.go).
func TestRealtimeDecoderEvents(t *testing.T) {
	cases := []struct {
		name   string
		before []string
		line   string
		class  Class
		deltas []string
		all    bool
		why    string
	}{
		// Text, transcript and audio.
		{name: "text delta (beta)", line: `{"type":"response.text.delta",` + rtIdx + `,"delta":"Hi"}`, class: ClassContent, deltas: []string{`text(0,1)"Hi" path=[delta]`}},
		{name: "text delta (GA)", line: `{"type":"response.output_text.delta",` + rtIdx + `,"delta":"Hi"}`, class: ClassContent, deltas: []string{`text(0,1)"Hi" path=[delta]`}},
		{name: "text done (beta)", line: `{"type":"response.text.done",` + rtIdx + `,"text":"Hi"}`, class: ClassContent, deltas: []string{`text(0,1)"Hi" snapshot done path=[text]`}},
		{name: "text done (GA)", line: `{"type":"response.output_text.done",` + rtIdx + `,"text":"Hi"}`, class: ClassContent, deltas: []string{`text(0,1)"Hi" snapshot done path=[text]`}},
		{name: "transcript delta (beta)", line: `{"type":"response.audio_transcript.delta",` + rtIdx + `,"delta":"Hi"}`, class: ClassContent, deltas: []string{`transcript(0,1)"Hi"`}},
		{name: "transcript delta (GA)", line: `{"type":"response.output_audio_transcript.delta",` + rtIdx + `,"delta":"Hi"}`, class: ClassContent, deltas: []string{`transcript(0,1)"Hi"`}},
		{name: "transcript done (beta)", line: `{"type":"response.audio_transcript.done",` + rtIdx + `,"transcript":"Hi"}`, class: ClassContent, deltas: []string{`transcript(0,1)"Hi" snapshot done`}},
		{name: "transcript done (GA)", line: `{"type":"response.output_audio_transcript.done",` + rtIdx + `,"transcript":"Hi"}`, class: ClassContent, deltas: []string{`transcript(0,1)"Hi" snapshot done`}},
		{name: "audio delta (beta): an empty delta on the transcript part", line: `{"type":"response.audio.delta",` + rtIdx + `,"delta":"QVVESU8="}`, class: ClassContent, deltas: []string{`transcript(0,1)""`}},
		{name: "audio delta (GA)", line: `{"type":"response.output_audio.delta",` + rtIdx + `,"delta":"QVVESU8="}`, class: ClassContent, deltas: []string{`transcript(0,1)""`}},
		{name: "audio done (beta)", line: `{"type":"response.audio.done",` + rtIdx + `}`, class: ClassContent, deltas: []string{`transcript(0,1)""`}},
		{name: "audio done (GA)", line: `{"type":"response.output_audio.done",` + rtIdx + `}`, class: ClassContent, deltas: []string{`transcript(0,1)""`}},
		// Function calls.
		{name: "function call arguments delta", line: `{"type":"response.function_call_arguments.delta","response_id":"resp_1","item_id":"item_2","output_index":1,"call_id":"call_1","delta":"{\"a\":"}`, class: ClassContent, deltas: []string{`tool_call(1,0)"{\"a\":" path=[delta]`}},
		{name: "function call arguments done", line: `{"type":"response.function_call_arguments.done","response_id":"resp_1","item_id":"item_2","output_index":1,"call_id":"call_1","name":"f","arguments":"{}"}`, class: ClassContent, deltas: []string{`tool_call(1,0)"{}" snapshot done path=[arguments] name=f`}},
		// Items and parts.
		{name: "output item added (empty message)", line: rtItem, class: ClassFraming},
		{name: "output item done restates", line: `{"type":"response.output_item.done","response_id":"resp_1","output_index":0,"item":{"id":"item_1","type":"message","role":"assistant","content":[{"type":"output_audio","transcript":"Hi"},{"type":"output_text","text":"Yo"}]}}`, class: ClassContent, deltas: []string{`transcript(0,0)"Hi" snapshot done`, `text(0,1)"Yo" snapshot done path=[item content 1 text]`}},
		{name: "output item function call", line: `{"type":"response.output_item.done","response_id":"resp_1","output_index":2,"item":{"id":"item_3","type":"function_call","name":"f","call_id":"c","arguments":"{}"}}`, class: ClassContent, deltas: []string{`tool_call(2,0)"{}" snapshot done path=[item arguments] name=f`}},
		{name: "content part added", line: `{"type":"response.content_part.added",` + rtIdx + `,"part":{"type":"audio","transcript":""}}`, class: ClassContent, deltas: []string{`transcript(0,1)""`}},
		{name: "content part done", line: `{"type":"response.content_part.done",` + rtIdx + `,"part":{"type":"text","text":"Hi"}}`, class: ClassContent, deltas: []string{`text(0,1)"Hi" snapshot done path=[part text]`}},
		{name: "content part done without its text completes, never empties", line: `{"type":"response.content_part.done",` + rtIdx + `,"part":{"type":"audio"}}`, class: ClassContent, deltas: []string{`transcript(0,1)"" done`}},
		// Conversation items.
		{name: "conversation item of this response is decoded", before: []string{rtItem}, line: `{"type":"conversation.item.done","previous_item_id":"item_0","item":{"id":"item_1","type":"message","role":"assistant","content":[{"type":"audio","transcript":"Hi"}]}}`, class: ClassContent, deltas: []string{`transcript(0,0)"Hi" snapshot done`}},
		{name: "conversation item added (GA) of this response", before: []string{rtItem}, line: `{"type":"conversation.item.added","item":{"id":"item_1","type":"message","role":"assistant","content":[]}}`, class: ClassFraming},
		{name: "an open echo of this response's item carrying text is undecoded", before: []string{rtItem}, line: `{"type":"conversation.item.added","item":{"id":"item_1","type":"message","role":"assistant","content":[{"type":"audio","transcript":"Hi"}]}}`, class: ClassUndecoded, why: "open echo"},
		{name: "a restatement equal to its deltas is a snapshot", before: []string{`{"type":"response.audio_transcript.delta",` + rtIdx + `,"delta":"Hi"}`}, line: `{"type":"response.audio_transcript.done",` + rtIdx + `,"transcript":"Hi"}`, class: ClassContent, deltas: []string{`transcript(0,1)"Hi" snapshot done`}},
		{name: "a restatement that differs from its deltas is undecoded", before: []string{`{"type":"response.audio_transcript.delta",` + rtIdx + `,"delta":"Hi"}`}, line: `{"type":"response.audio_transcript.done",` + rtIdx + `,"transcript":"Bye"}`, class: ClassUndecoded, why: "differs"},
		{name: "response.done restating a different text is undecoded, not the end", before: []string{rtItem, `{"type":"response.text.delta","response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":0,"delta":"Hi"}`}, line: `{"type":"response.done","response":{"id":"resp_1","output":[{"id":"item_1","type":"message","role":"assistant","content":[{"type":"text","text":"Bye"}]}]}}`, class: ClassUndecoded, why: "differs"},
		{name: "the client's own text echoed", line: `{"type":"conversation.item.created","item":{"id":"item_u","type":"message","role":"user","content":[{"type":"input_text","text":"hello"}]}}`, class: ClassFraming},
		{name: "the client's tool output echoed", line: `{"type":"conversation.item.created","item":{"id":"item_o","type":"function_call_output","call_id":"c","output":"42"}}`, class: ClassFraming},
		{name: "another item with no text", line: `{"type":"conversation.item.created","item":{"id":"item_x","type":"message","role":"assistant","content":[{"type":"audio","audio":"QVVESU8="}]}}`, class: ClassFraming},
		{name: "another response's output, retrieved, is undecoded", line: `{"type":"conversation.item.retrieved",` + rtAsstOK + `}`, class: ClassUndecoded, why: "not this response's output"},
		{name: "an assistant item with text posing as input", line: `{"type":"conversation.item.created","item":{"id":"item_y","type":"message","role":"user","content":[{"type":"output_text","text":"x"}]}}`, class: ClassUndecoded, why: "not this response's output"},
		// The response.
		{name: "response created", line: `{"type":"response.created","response":{"id":"resp_1","object":"realtime.response","status":"in_progress","output":[],"usage":null}}`, class: ClassFraming},
		{name: "response done restates and ends", line: `{"type":"response.done","response":{"id":"resp_1","status":"cancelled","status_details":{"type":"cancelled","reason":"client_cancelled"},"output":[{"id":"item_1","type":"message","role":"assistant","content":[{"type":"audio","transcript":"Hi"}]}],"usage":{"total_tokens":3}}}`, class: ClassContent, all: true, deltas: []string{`transcript(0,0)"Hi" snapshot done`}},
		{name: "response done, failed with an error code", line: `{"type":"response.done","response":{"id":"resp_1","status":"failed","status_details":{"type":"failed","error":{"type":"server_error","code":"x"}},"output":[]}}`, class: ClassContent, all: true},
		// Framing.
		{name: "session updated (the preflight line)", line: strings.TrimSpace(RealtimePreflightEvent), class: ClassFraming},
		{name: "session created with its echoed configuration", line: `{"type":"session.created","event_id":"e","session":{"id":"s","instructions":"Be brief.","voice":"alloy"}}`, class: ClassFraming},
		{name: "transcription session updated", line: `{"type":"transcription_session.updated","session":{"id":"s"}}`, class: ClassFraming},
		{name: "conversation created", line: `{"type":"conversation.created","conversation":{"id":"c","object":"realtime.conversation"}}`, class: ClassFraming},
		{name: "rate limits", line: `{"type":"rate_limits.updated","rate_limits":[{"name":"tokens","limit":1,"remaining":0,"reset_seconds":1}]}`, class: ClassFraming},
		{name: "input buffer committed", line: `{"type":"input_audio_buffer.committed","previous_item_id":"a","item_id":"b"}`, class: ClassFraming},
		{name: "input buffer speech started", line: `{"type":"input_audio_buffer.speech_started","audio_start_ms":10,"item_id":"b"}`, class: ClassFraming},
		{name: "output audio buffer stopped", line: `{"type":"output_audio_buffer.stopped","response_id":"resp_1"}`, class: ClassFraming},
		{name: "item truncated", line: `{"type":"conversation.item.truncated","item_id":"b","content_index":0,"audio_end_ms":100}`, class: ClassFraming},
		{name: "item deleted", line: `{"type":"conversation.item.deleted","item_id":"b"}`, class: ClassFraming},
		{name: "the client's own speech transcribed", line: `{"type":"conversation.item.input_audio_transcription.completed","item_id":"b","content_index":0,"transcript":"hello"}`, class: ClassFraming},
		{name: "a blank line", line: "", class: ClassFraming},
		// Undecoded.
		{name: "error", line: `{"type":"error","error":{"type":"invalid_request_error","message":"bad event"}}`, class: ClassUndecoded, why: "error"},
		{name: "transcription failed", line: `{"type":"conversation.item.input_audio_transcription.failed","item_id":"b","error":{"message":"x"}}`, class: ClassUndecoded, why: "error"},
		{name: "unknown event", line: `{"type":"response.mcp_call_arguments.delta",` + rtIdx + `,"delta":"x"}`, class: ClassUndecoded, why: "event type response.mcp_call_arguments.delta"},
		{name: "not JSON", line: "data: hi", class: ClassUndecoded, why: "not a JSON object"},
		{name: "no type", line: `{"delta":"hi"}`, class: ClassUndecoded, why: "without a type"},
		{name: "another response", before: []string{rtItem}, line: `{"type":"response.text.delta","response_id":"resp_2","item_id":"i","output_index":0,"content_index":0,"delta":"x"}`, class: ClassUndecoded, why: "another response"},
		{name: "another response's done", before: []string{rtItem}, line: `{"type":"response.done","response":{"id":"resp_2","output":[]}}`, class: ClassUndecoded, why: "another response"},
		{name: "unmodelled text field", line: `{"type":"response.audio_transcript.delta",` + rtIdx + `,"delta":"x","logprobs":[{"token":"x"}]}`, class: ClassUndecoded, why: "unmodelled field logprobs"},
		{name: "a numeric unknown field is not content", line: `{"type":"response.text.delta",` + rtIdx + `,"delta":"x","sequence":7}`, class: ClassContent, deltas: []string{`text(0,1)"x" path=[delta]`}},
		{name: "a delta without its index", line: `{"type":"response.text.delta","output_index":0,"delta":"x"}`, class: ClassUndecoded, why: "without content_index"},
		{name: "a delta that is not a string", line: `{"type":"response.text.delta",` + rtIdx + `,"delta":7}`, class: ClassUndecoded, why: "delta is not a string"},
		{name: "an output item of an unknown type", line: `{"type":"response.output_item.done","output_index":0,"item":{"id":"i","type":"mcp_call","output":"x"}}`, class: ClassUndecoded, why: "output item type mcp_call"},
		{name: "a content part of an unknown type", line: `{"type":"response.content_part.done",` + rtIdx + `,"part":{"type":"image","url":"x"}}`, class: ClassUndecoded, why: "content part type image"},
		{name: "response created with output text", line: `{"type":"response.created","response":{"id":"resp_1","output":[{"type":"message","content":[{"type":"text","text":"x"}]}]}}`, class: ClassUndecoded, why: "before completion"},
		{name: "status details with a message", line: `{"type":"response.done","response":{"id":"resp_1","status_details":{"type":"failed","error":{"type":"x","message":"leak"}},"output":[]}}`, class: ClassUndecoded, why: "status_details error field message"},
		{name: "an unknown session field with text is still framing only if known", line: `{"type":"session.updated","session":{},"note":"x"}`, class: ClassUndecoded, why: "unmodelled field note"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := rtLine(t, tc.before, tc.line)
			if ev.Class != tc.class {
				t.Fatalf("class = %s (why %q), want %s", ev.Class, ev.Why, tc.class)
			}
			if !ev.Realtime {
				t.Fatal("event not marked realtime")
			}
			if tc.why != "" && !strings.Contains(ev.Why, tc.why) {
				t.Fatalf("why = %q, want it to contain %q", ev.Why, tc.why)
			}
			if ev.DoneAll != tc.all {
				t.Fatalf("done_all = %v, want %v", ev.DoneAll, tc.all)
			}
			var got []string
			for _, d := range ev.Deltas {
				got = append(got, rtDelta(d))
			}
			if !reflect.DeepEqual(got, tc.deltas) {
				t.Fatalf("deltas = %q, want %q", got, tc.deltas)
			}
		})
	}
}

// TestRealtimeDecoderWire: the realtime format names its wire.
func TestRealtimeDecoderWire(t *testing.T) {
	if w := NewDecoder(FormatRealtime).Wire(); w != WireOpenAIRealtime {
		t.Fatalf("wire = %q, want %q", w, WireOpenAIRealtime)
	}
}

// TestRealtimeDecoderChunkingEverySplit decodes each realtime fixture cut in
// two at every byte, and in three at a sweep of points, and wants the same
// events as one whole read.
func TestRealtimeDecoderChunkingEverySplit(t *testing.T) {
	for _, file := range []string{"openai_realtime_beta.jsonl", "openai_realtime_ga.jsonl"} {
		body, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		_, whole := decodeAll(FormatRealtime, body, func() int { return len(body) })
		want := render(whole)
		for cut := 1; cut < len(body); cut++ {
			got := renderChunks(t, body, cut, len(body))
			if got != want {
				t.Fatalf("%s cut at %d: decode differs:\n%s\nwant:\n%s", file, cut, got, want)
			}
		}
		for a := 1; a < len(body); a += 37 {
			for b := a + 1; b < len(body); b += 53 {
				if got := renderChunks(t, body, a, b); got != want {
					t.Fatalf("%s cut at %d and %d: decode differs", file, a, b)
				}
			}
		}
	}
}

// renderChunks decodes body fed as body[:a], body[a:b], body[b:].
func renderChunks(t *testing.T, body []byte, a, b int) string {
	t.Helper()
	d := NewDecoder(FormatRealtime)
	var evs []Event
	evs = append(evs, d.Feed(body[:a])...)
	evs = append(evs, d.Feed(body[a:b])...)
	evs = append(evs, d.Feed(body[b:])...)
	evs = append(evs, d.Finish()...)
	if !bytes.Equal(rawOf(evs), body) {
		t.Fatalf("cut %d/%d: events' raw bytes do not reassemble the body", a, b)
	}
	return render(evs)
}

// TestRealtimeDecoderLineAcrossFeeds: a line fed in pieces is one event,
// completed only by its newline; Pending counts its buffered bytes.
func TestRealtimeDecoderLineAcrossFeeds(t *testing.T) {
	line := `{"type":"response.audio_transcript.delta",` + rtIdx + `,"delta":"It is a NIGHTJAR."}` + "\n"
	d := NewDecoder(FormatRealtime)
	fed := 0
	for i := 0; i < len(line)-1; i += 5 {
		end := min(i+5, len(line)-1)
		if evs := d.Feed([]byte(line[i:end])); len(evs) != 0 {
			t.Fatalf("an unterminated line completed %d events", len(evs))
		}
		fed = end
		if d.Pending() != fed {
			t.Fatalf("pending = %d, want %d", d.Pending(), fed)
		}
	}
	evs := d.Feed([]byte("\n"))
	if len(evs) != 1 || string(evs[0].Raw) != line {
		t.Fatalf("got %d events, raw %q", len(evs), rawOf(evs))
	}
	if got := rtDelta(evs[0].Deltas[0]); got != `transcript(0,1)"It is a NIGHTJAR."` {
		t.Fatalf("delta = %s", got)
	}
	if d.Pending() != 0 {
		t.Fatalf("pending after the newline = %d", d.Pending())
	}
	// Two lines and the start of a third in one chunk.
	two := line + line + `{"type":"response.audio.delta",`
	if evs := d.Feed([]byte(two)); len(evs) != 2 {
		t.Fatalf("got %d events, want 2", len(evs))
	}
	if d.Pending() != len(`{"type":"response.audio.delta",`) {
		t.Fatalf("pending = %d", d.Pending())
	}
}

// TestRealtimeDecoderFinishUnterminated: the last line without its newline
// is decoded at Finish, its bytes kept exactly.
func TestRealtimeDecoderFinishUnterminated(t *testing.T) {
	cases := []struct {
		name  string
		tail  string
		class Class
	}{
		{"a whole event", `{"type":"response.text.delta",` + rtIdx + `,"delta":"Hi"}`, ClassContent},
		{"a cut-off event", `{"type":"response.text.delta",` + rtIdx + `,"del`, ClassUndecoded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := NewDecoder(FormatRealtime)
			if evs := d.Feed([]byte(tc.tail)); len(evs) != 0 {
				t.Fatalf("Feed returned %d events", len(evs))
			}
			evs := d.Finish()
			if len(evs) != 1 || string(evs[0].Raw) != tc.tail || evs[0].Class != tc.class {
				t.Fatalf("Finish = %+v", evs)
			}
			if d.Pending() != 0 || len(d.Finish()) != 0 {
				t.Fatal("Finish left bytes behind")
			}
		})
	}
}

// TestRealtimeReencodeIsOneLine: a redacted realtime event is written back
// as one compacted line.
func TestRealtimeReencodeIsOneLine(t *testing.T) {
	ev := rtLine(t, nil, `{"type":"response.output_text.delta",`+rtIdx+`,"delta":"<secret>\nline"}`)
	out, err := Reencode(ev, []Patch{{Path: ev.Deltas[0].Path, Value: "[redacted]\n<ok>"}})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"content_index":1,"delta":"[redacted]\n<ok>","item_id":"item_1","output_index":0,"response_id":"resp_1","type":"response.output_text.delta"}` + "\n"
	if string(out) != want {
		t.Fatalf("got %q\nwant %q", out, want)
	}
	if bytes.Count(out, []byte("\n")) != 1 {
		t.Fatal("a re-encoded realtime event spans more than one line")
	}
}

// TestRealtimeTranscriptIsTextLike: a transcript is checked as text; it is
// a part type of its own, so a whole-text (schema) check of a response's
// text parts does not read it.
func TestRealtimeTranscriptIsTextLike(t *testing.T) {
	if !PartTranscript.TextLike() {
		t.Fatal("a transcript is not text-like")
	}
	if PartTranscript == PartText {
		t.Fatal("a transcript is the text part type")
	}
}
