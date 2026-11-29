package wire_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/streamguard/engine"
	"github.com/marmutapp/superbased-observer/internal/streamguard/wire"
)

// These tests run the realtime decoder under the guard engine, unchanged
// (internal/streamguard/engine is not edited by lane W3-REALTIME): the
// engine picks the decoder by wire.FormatFor(RealtimeEventsContentType).

// transcriptChecker aborts a text-like part (a transcript) that contains
// marker, and records every text it is asked about.
type transcriptChecker struct {
	marker string
	texts  []string
	tools  []string
}

func (c *transcriptChecker) CheckText(_ context.Context, ref wire.PartRef, text string) (engine.Decision, error) {
	c.texts = append(c.texts, string(ref.Type)+":"+text)
	if c.marker != "" && strings.Contains(text, c.marker) {
		return engine.Decision{Action: engine.ActionAbort, Criterion: "marker", Reason: "protected"}, nil
	}
	return engine.Decision{Action: engine.ActionPass}, nil
}

func (c *transcriptChecker) CheckToolCall(_ context.Context, name string, args []byte) (engine.Decision, error) {
	c.tools = append(c.tools, name+":"+string(args))
	return engine.Decision{Action: engine.ActionPass}, nil
}

// One response of a realtime session, one event per line: audio before
// any transcript (A1), between the transcript's deltas (A2), after them
// (A3), then the transcript's done event, which completes the part.
var rtResponse = []string{
	`{"type":"response.created","response":{"id":"resp_1","object":"realtime.response","status":"in_progress","output":[]}}`,
	`{"type":"response.content_part.added","response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":0,"part":{"type":"audio","transcript":""}}`,
	`{"type":"response.audio.delta","response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":0,"delta":"QVVESU8x"}`,
	`{"type":"response.audio_transcript.delta","response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":0,"delta":"It is a "}`,
	`{"type":"response.audio.delta","response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":0,"delta":"QVVESU8y"}`,
	`{"type":"response.audio_transcript.delta","response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":0,"delta":"NIGHTJAR."}`,
	`{"type":"response.audio.delta","response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":0,"delta":"QVVESU8z"}`,
	`{"type":"response.audio.done","response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":0}`,
	`{"type":"response.audio_transcript.done","response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":0,"transcript":"It is a NIGHTJAR."}`,
	`{"type":"response.done","response":{"id":"resp_1","status":"completed","output":[{"id":"item_1","type":"message","role":"assistant","content":[{"type":"audio","transcript":"It is a NIGHTJAR."}]}],"usage":{"total_tokens":9}}}`,
}

// audioOf names the audio deltas a release carries, in order.
func audioOf(rel []byte) string {
	var out []string
	for _, a := range []string{"QVVESU8x", "QVVESU8y", "QVVESU8z"} {
		if bytes.Contains(rel, []byte(a)) {
			out = append(out, a[len(a)-1:])
		}
	}
	return strings.Join(out, "")
}

// TestRealtimeAudioHeldUnderTranscriptVerdict: under a holding mode an
// audio delta is released only under its transcript part's verdict, never
// checked itself, and dropped when the transcript aborts.
func TestRealtimeAudioHeldUnderTranscriptVerdict(t *testing.T) {
	cases := []struct {
		name   string
		mode   engine.Mode
		marker string
		// afterLine is the audio released by the end of each Write (index =
		// line), "-" for "the stream has aborted".
		afterLine [10]string
		atClose   string
		abort     bool
	}{
		{
			name:      "part_complete: held until the transcript part completes and passes",
			mode:      engine.ModePartComplete,
			afterLine: [10]string{"", "", "", "", "", "", "", "", "xyz", "xyz"},
			atClose:   "xyz",
		},
		{
			name: "part_complete: dropped when the transcript aborts", mode: engine.ModePartComplete, marker: "NIGHTJAR",
			afterLine: [10]string{"", "", "", "", "", "", "", "", "-", "-"}, abort: true,
		},
		{
			name:      "buffer_all: nothing before Close, then all of it",
			mode:      engine.ModeBufferAll,
			afterLine: [10]string{"", "", "", "", "", "", "", "", "", ""},
			atClose:   "xyz",
		},
		{
			name: "buffer_all: dropped when the transcript aborts", mode: engine.ModeBufferAll, marker: "NIGHTJAR",
			afterLine: [10]string{"", "", "", "", "", "", "", "", "-", "-"}, abort: true,
		},
		{
			// hold_chars:4 releases audio at its place in the transcript:
			// A2 (after "It is a ", 8 runes) once the checked text is 4 runes
			// past it, A3 at the part's end. A1 arrived before any of the
			// transcript, at place 0: it waits for the first check of the
			// transcript (line 3) instead of passing unchecked (W3 merge,
			// MP-RT-2; this was the documented hold_chars residual).
			name:      "hold_chars: at its place in the transcript",
			mode:      engine.ModeHoldChars,
			afterLine: [10]string{"", "", "", "x", "x", "xy", "xy", "xy", "xyz", "xyz"},
			atClose:   "xyz",
		},
		{
			name: "hold_chars: the rest dropped when the transcript aborts", mode: engine.ModeHoldChars, marker: "NIGHTJAR",
			afterLine: [10]string{"", "", "", "x", "x", "-", "-", "-", "-", "-"}, abort: true,
		},
		{
			// MP-RT-2: a transcript that aborts on its first text releases no
			// audio at all, the leading delta included.
			name: "hold_chars: leading audio dropped when the first transcript text aborts", mode: engine.ModeHoldChars, marker: "It is",
			afterLine: [10]string{"", "", "", "-", "-", "-", "-", "-", "-", "-"}, abort: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ck := &transcriptChecker{marker: tc.marker}
			g, err := engine.NewFactory(engine.Config{Mode: tc.mode, HoldChars: 4}, ck).
				NewStream(context.Background(), engine.Meta{ContentType: wire.RealtimeEventsContentType, Streaming: true, StatusCode: 200})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			var released []byte
			aborted := false
			for i, line := range rtResponse {
				rel, v, _ := g.Write(ctx, []byte(line+"\n"))
				released = append(released, rel...)
				if v.Action == engine.VerdictAbort {
					aborted = true
				}
				if v.Undecoded != 0 {
					t.Fatalf("line %d: %d undecoded events", i, v.Undecoded)
				}
				want := tc.afterLine[i]
				if want == "-" {
					if !aborted {
						t.Fatalf("line %d: verdict %s, want abort", i, v.Action)
					}
					if len(rel) != 0 {
						t.Fatalf("line %d: an aborted stream released %q", i, rel)
					}
					continue
				}
				if got := audioOf(released); got != want {
					t.Fatalf("line %d: audio released %q, want %q", i, got, want)
				}
			}
			rel, v, _ := g.Close(ctx)
			released = append(released, rel...)
			if tc.abort {
				if v.Action != engine.VerdictAbort {
					t.Fatalf("close verdict %s, want abort", v.Action)
				}
				if strings.Contains(string(released), "QVVESU8y") || strings.Contains(string(released), "QVVESU8z") {
					t.Fatalf("audio after the transcript's unchecked text was released: %q", released)
				}
			} else {
				if got := audioOf(released); got != tc.atClose {
					t.Fatalf("audio released at close %q, want %q", got, tc.atClose)
				}
				// Released bytes are the upstream lines, in order.
				if want := strings.Join(rtResponse, "\n") + "\n"; string(released) != want {
					t.Fatalf("released bytes differ from the upstream lines:\n%s", released)
				}
			}
			// The audio itself is never checked, as text or as a tool call.
			for _, s := range append(append([]string(nil), ck.texts...), ck.tools...) {
				if strings.Contains(s, "QVVESU8") {
					t.Fatalf("a check saw audio: %q", s)
				}
			}
			if len(ck.tools) != 0 {
				t.Fatalf("an audio part was checked as a tool call: %q", ck.tools)
			}
		})
	}
}

// TestRealtimeTranscriptRedactionAborts: a transcript cannot be redacted
// (its audio could not be redacted to match), so a redact decision aborts
// the response rather than release the original audio.
func TestRealtimeTranscriptRedactionAborts(t *testing.T) {
	ck := redactChecker{}
	g, err := engine.NewFactory(engine.Config{Mode: engine.ModePartComplete}, ck).
		NewStream(context.Background(), engine.Meta{ContentType: wire.RealtimeEventsContentType})
	if err != nil {
		t.Fatal(err)
	}
	var released []byte
	for _, line := range rtResponse {
		rel, _, _ := g.Write(context.Background(), []byte(line+"\n"))
		released = append(released, rel...)
	}
	_, v, _ := g.Close(context.Background())
	if v.Action != engine.VerdictAbort || v.Criterion != "marker" {
		t.Fatalf("verdict = %+v, want an abort", v)
	}
	if audioOf(released) != "" {
		t.Fatalf("audio released under a redacted transcript: %q", released)
	}
}

type redactChecker struct{}

func (redactChecker) CheckText(_ context.Context, _ wire.PartRef, text string) (engine.Decision, error) {
	if strings.Contains(text, "NIGHTJAR") {
		return engine.Decision{Action: engine.ActionRedact, Criterion: "marker", Replacement: "[removed]"}, nil
	}
	return engine.Decision{Action: engine.ActionPass}, nil
}

func (redactChecker) CheckToolCall(context.Context, string, []byte) (engine.Decision, error) {
	return engine.Decision{Action: engine.ActionPass}, nil
}

// TestRealtimeTextRedactionReencodesLines: a text part (no audio) can be
// redacted: under part_complete its events are released re-encoded, each
// still one line, the replacement in place of the text and no line carrying
// the redacted text.
func TestRealtimeTextRedactionReencodesLines(t *testing.T) {
	lines := []string{
		`{"type":"response.created","response":{"id":"resp_1","status":"in_progress","output":[]}}`,
		`{"type":"response.output_text.delta","response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":0,"delta":"It is a "}`,
		`{"type":"response.output_text.delta","response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":0,"delta":"NIGHTJAR."}`,
		`{"type":"response.output_text.done","response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":0,"text":"It is a NIGHTJAR."}`,
		`{"type":"response.done","response":{"id":"resp_1","status":"completed","output":[{"id":"item_1","type":"message","role":"assistant","content":[{"type":"output_text","text":"It is a NIGHTJAR."}]}]}}`,
	}
	g, err := engine.NewFactory(engine.Config{Mode: engine.ModePartComplete}, redactChecker{}).
		NewStream(context.Background(), engine.Meta{ContentType: wire.RealtimeEventsContentType})
	if err != nil {
		t.Fatal(err)
	}
	var released []byte
	for _, line := range lines {
		rel, _, _ := g.Write(context.Background(), []byte(line+"\n"))
		released = append(released, rel...)
	}
	rel, v, _ := g.Close(context.Background())
	released = append(released, rel...)
	if v.Action != engine.VerdictRedact {
		t.Fatalf("verdict %+v, want redact", v)
	}
	out := strings.Split(strings.TrimSuffix(string(released), "\n"), "\n")
	if len(out) != len(lines) {
		t.Fatalf("released %d lines, want %d:\n%s", len(out), len(lines), released)
	}
	if strings.Contains(string(released), "NIGHTJAR") || !strings.Contains(string(released), "[removed]") {
		t.Fatalf("released:\n%s", released)
	}
}

// restating is one response whose transcript part (output 0, content 0,
// item item_1) is carried by two deltas and then RESTATED by every event
// that restates output: the transcript's .done, content_part.done,
// output_item.done, the conversation.item.done echo of the same item, and
// response.done. Each field is the text that event carries.
type restating struct {
	delta1, delta2, done, part, item, echo, response string
	// extra lines after response.done (an echo of another item).
	extra []string
	// added, when set, is the text of a conversation.item.added echo of the
	// same item sent while the response is still open (before the .done).
	added string
}

func (r restating) lines() []string {
	idx := `"response_id":"resp_1","item_id":"item_1","output_index":0,"content_index":0`
	content := func(s string) string { return `[{"type":"output_audio","transcript":"` + s + `"}]` }
	var added []string
	if r.added != "" {
		added = []string{`{"type":"conversation.item.added","previous_item_id":"item_0","item":{"id":"item_1","type":"message","role":"assistant","content":` + content(r.added) + `}}`}
	}
	head := []string{
		`{"type":"response.created","response":{"id":"resp_1","status":"in_progress","output":[]}}`,
		`{"type":"response.output_item.added","response_id":"resp_1","output_index":0,"item":{"id":"item_1","type":"message","role":"assistant","content":[]}}`,
		`{"type":"response.output_audio_transcript.delta",` + idx + `,"delta":"` + r.delta1 + `"}`,
		`{"type":"response.output_audio.delta",` + idx + `,"delta":"QVVESU8x"}`,
		`{"type":"response.output_audio_transcript.delta",` + idx + `,"delta":"` + r.delta2 + `"}`,
	}
	tail := []string{
		`{"type":"response.output_audio_transcript.done",` + idx + `,"transcript":"` + r.done + `"}`,
		`{"type":"response.content_part.done",` + idx + `,"part":{"type":"output_audio","transcript":"` + r.part + `"}}`,
		`{"type":"response.output_item.done","response_id":"resp_1","output_index":0,"item":{"id":"item_1","type":"message","role":"assistant","content":` + content(r.item) + `}}`,
		`{"type":"conversation.item.done","previous_item_id":"item_0","item":{"id":"item_1","type":"message","role":"assistant","content":` + content(r.echo) + `}}`,
		`{"type":"response.done","response":{"id":"resp_1","status":"completed","output":[{"id":"item_1","type":"message","role":"assistant","content":` + content(r.response) + `}],"usage":{"total_tokens":9}}}`,
	}
	out := append(append(head, added...), tail...)
	return append(out, r.extra...)
}

// TestRealtimeRestatementsNeverReleaseBlockedText: the events that restate
// a part's output (its .done, content_part.done, output_item.done, an item
// echo, response.done) are decoded as snapshots of the same part (or, for
// an item that is not this response's, undecoded), never framing; so under
// every holding mode none of them releases text a verdict blocked: when the
// deltas carry the blocked text, when only a restatement does (it differs
// from the deltas, so the part is checked again), when only response.done
// does, and when another item's echo does.
func TestRealtimeRestatementsNeverReleaseBlockedText(t *testing.T) {
	const clean, bad = "It is a bird.", "It is a NIGHTJAR."
	cases := []struct {
		name string
		r    restating
	}{
		{"the deltas carry the blocked text", restating{"It is a ", "NIGHTJAR.", bad, bad, bad, bad, bad, nil, ""}},
		{"the deltas carry it and every restatement is clean", restating{"It is a ", "NIGHTJAR.", clean, clean, clean, clean, clean, nil, ""}},
		{"only the restatements carry it", restating{"It is a ", "bird.", bad, bad, bad, bad, bad, nil, ""}},
		{"only content_part.done carries it", restating{"It is a ", "bird.", clean, bad, clean, clean, clean, nil, ""}},
		{"only output_item.done carries it", restating{"It is a ", "bird.", clean, clean, bad, clean, clean, nil, ""}},
		{"only the item echo carries it", restating{"It is a ", "bird.", clean, clean, clean, bad, clean, nil, ""}},
		{"only response.done carries it", restating{"It is a ", "bird.", clean, clean, clean, clean, bad, nil, ""}},
		{"only an open item echo (conversation.item.added) carries it", restating{"It is a ", "bird.", clean, clean, clean, clean, clean, nil, bad}},
		{"another item's echo carries it", restating{"It is a ", "bird.", clean, clean, clean, clean, clean, []string{
			`{"type":"conversation.item.retrieved","item":{"id":"item_9","type":"message","role":"assistant","content":[{"type":"output_audio","transcript":"` + bad + `"}]}}`,
		}, ""}},
	}
	for _, tc := range cases {
		for _, mode := range []engine.Mode{engine.ModeHoldChars, engine.ModePartComplete, engine.ModeBufferAll} {
			t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
				g, err := engine.NewFactory(engine.Config{Mode: mode, HoldChars: 4}, &transcriptChecker{marker: "NIGHTJAR"}).
					NewStream(context.Background(), engine.Meta{ContentType: wire.RealtimeEventsContentType, Streaming: true, StatusCode: 200})
				if err != nil {
					t.Fatal(err)
				}
				var released []byte
				aborted := false
				for _, line := range tc.r.lines() {
					rel, v, _ := g.Write(context.Background(), []byte(line+"\n"))
					released = append(released, rel...)
					aborted = aborted || v.Action == engine.VerdictAbort
				}
				rel, v, _ := g.Close(context.Background())
				released = append(released, rel...)
				if !aborted && v.Action != engine.VerdictAbort {
					t.Fatalf("verdict %+v, want an abort", v)
				}
				if bytes.Contains(released, []byte("NIGHTJAR")) {
					t.Fatalf("blocked text released:\n%s", released)
				}
				// When the blocked text is this response's own part,
				// response.done (which restates and ends it) is held with the
				// part and dropped with it. Another item's echo comes after a
				// clean response.done, which is rightly released.
				if tc.r.extra == nil && bytes.Contains(released, []byte(`"type":"response.done"`)) {
					t.Fatalf("response.done released past the verdict that blocked its part:\n%s", released)
				}
			})
		}
	}
}

// TestRealtimeGuardPreflight: the session's preflight line decodes as
// framing (Undecoded 0) under every mode of a guard that decodes realtime,
// and counts undecoded under a guard that cannot (an unknown content type,
// an encoded body), which the session refuses with
// realtime_guard_unavailable.
func TestRealtimeGuardPreflight(t *testing.T) {
	cases := []struct {
		name, contentType, encoding string
		undecoded                   bool
	}{
		{"realtime events", wire.RealtimeEventsContentType, "", false},
		{"an unknown content type", "application/octet-stream", "", true},
		{"an encoded body", wire.RealtimeEventsContentType, "gzip", true},
	}
	for _, tc := range cases {
		for _, mode := range engine.Modes() {
			t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
				g, err := engine.NewFactory(engine.Config{Mode: mode, HoldChars: 8}, &transcriptChecker{}).
					NewStream(context.Background(), engine.Meta{ContentType: tc.contentType, ContentEncoding: tc.encoding, Streaming: true, StatusCode: 200})
				if err != nil {
					t.Fatal(err)
				}
				_, v, err := g.Write(context.Background(), []byte(wire.RealtimePreflightEvent))
				if err != nil {
					t.Fatal(err)
				}
				if got := v.Undecoded > 0; got != tc.undecoded {
					t.Fatalf("undecoded = %d, want undecoded %v", v.Undecoded, tc.undecoded)
				}
				// The session then closes the preflight stream with a
				// cancelled context: nothing more is released.
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				if rel, _, _ := g.Close(ctx); len(rel) != 0 {
					t.Fatalf("a cancelled close released %q", rel)
				}
			})
		}
	}
}
