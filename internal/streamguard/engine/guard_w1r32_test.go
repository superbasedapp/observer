package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/streamguard/wire"
)

// The review W1R-32 guard cases (the decoder halves are in
// wire/w1r32_test.go) and the whole-text check (N4).

// TestMarkerAcrossUndecodedEvents: undecoded events are checked as one
// running text per (event name, JSON path), so a marker split across two of
// them is caught on the second and its second half is never released.
func TestMarkerAcrossUndecodedEvents(t *testing.T) {
	head := "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"hello \"}\n\n"
	undec := func(text string) string {
		q, _ := json.Marshal(text)
		return "event: response.audio.transcript.delta\ndata: {\"type\":\"response.audio.transcript.delta\",\"item_id\":\"it_1\",\"delta\":" + string(q) + "}\n\n"
	}
	body := head + undec("the NIGH") + undec("TJAR flew") + undec(" away") + "data: [DONE]\n\n"
	for _, m := range holdModes {
		t.Run(string(m), func(t *testing.T) {
			c := &markerChecker{protected: "nightjar"}
			rel, v, _ := run(newGuard(t, cfgFor(m), c, sse), [][]byte{[]byte(body)})
			if v.Action != VerdictAbort {
				t.Fatalf("verdict %+v, want abort (checked %q)", v, c.texts)
			}
			if bytes.Contains(rel, []byte("TJAR")) || bytes.Contains(rel, []byte("away")) {
				t.Fatalf("released the marker's second half or what followed: %q", rel)
			}
			// A clean stream at the same paths releases everything.
			clean := head + undec("the robin") + undec(" flew") + "data: [DONE]\n\n"
			rel, v, err := run(newGuard(t, cfgFor(m), &markerChecker{protected: "nightjar"}, sse), [][]byte{[]byte(clean)})
			if err != nil || !bytes.Equal(rel, []byte(clean)) || v.Undecoded != 2 {
				t.Fatalf("clean run: err %v verdict %+v released %q", err, v, rel)
			}
		})
	}
	// Different paths are not joined (a documented residual): the marker
	// split between a transcript and an unrelated field is not one text.
	other := head + undec("the NIGH") +
		"event: response.audio.other\ndata: {\"type\":\"response.audio.other\",\"note\":\"TJAR\"}\n\n" + "data: [DONE]\n\n"
	if _, v, _ := run(newGuard(t, cfgFor(ModePartComplete), &markerChecker{protected: "nightjar"}, sse), [][]byte{[]byte(other)}); v.Action == VerdictAbort {
		t.Fatalf("paths were joined across event types: %+v", v)
	}
}

// TestPassModeBuffersBounded: pass holds no event but tracks each part's
// text until it is checked, and the decoder an unterminated event; both are
// bounded by MaxHeldBytes. Closed aborts the rest; open stops checking,
// flags the verdict and passes the rest unchanged.
func TestPassModeBuffersBounded(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"content\":[]}}\n\n")
	b.WriteString("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"word%03d \"}}\n\n", i)
	}
	b.WriteString("event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	stream := b.Bytes()
	chunks := [][]byte{}
	for i := 0; i < len(stream); i += 97 {
		chunks = append(chunks, stream[i:min(i+97, len(stream))])
	}
	const bound = 512 // the open part's text passes it at about word064

	t.Run("closed aborts", func(t *testing.T) {
		g := newGuard(t, Config{Mode: ModePass, MaxHeldBytes: bound}, &markerChecker{}, sse)
		rel, v, _ := run(g, chunks)
		if v.Action != VerdictAbort || v.Criterion != CriterionHeldBytesExceeded {
			t.Fatalf("verdict %+v, want abort held_bytes_exceeded", v)
		}
		if len(rel) >= len(stream) {
			t.Fatal("closed pass released the whole stream past its bound")
		}
	})
	t.Run("open stops checking and passes", func(t *testing.T) {
		c := &markerChecker{protected: "word150"}
		g := newGuard(t, Config{Mode: ModePass, MaxHeldBytes: bound, FailMode: FailOpen}, c, sse)
		rel, v, err := run(g, chunks)
		if err != nil || !bytes.Equal(rel, stream) {
			t.Fatalf("open pass must release everything: err %v, %d of %d bytes", err, len(rel), len(stream))
		}
		if v.Action != VerdictPass || v.Criterion != CriterionGuardError || !strings.Contains(v.Reason, "bound") {
			t.Fatalf("verdict %+v, want a pass flagged with the stopped check", v)
		}
		if len(c.texts) != 0 {
			t.Fatalf("checks ran after the bound: %q", c.texts)
		}
		gg := g.(*guard)
		if gg.textBytes != 0 || len(gg.parts) != 0 || gg.dec != nil {
			t.Fatalf("stopped guard still tracks state: text %d parts %d", gg.textBytes, len(gg.parts))
		}
	})
	t.Run("an unterminated event is bounded too", func(t *testing.T) {
		g := newGuard(t, Config{Mode: ModePass, MaxHeldBytes: bound}, &markerChecker{}, sse)
		_, v, _ := g.Write(context.Background(), append([]byte("data: "), bytes.Repeat([]byte("x"), 2*bound)...))
		if v.Action != VerdictAbort || v.Criterion != CriterionHeldBytesExceeded {
			t.Fatalf("verdict %+v, want abort", v)
		}
	})
	t.Run("under the bound nothing changes", func(t *testing.T) {
		rel, v, err := run(newGuard(t, Config{Mode: ModePass}, &markerChecker{}, sse), chunks)
		if err != nil || !bytes.Equal(rel, stream) || v.Action != VerdictPass || v.Criterion != "" {
			t.Fatalf("err %v verdict %+v", err, v)
		}
	})
}

// TestHoldCharsChecksOnlyNewText: each hold_chars check of an open part sees
// the new text and at most N+HoldCharsLookback characters before it, never
// the whole part, so its cost does not grow with the part; the part is
// checked whole once, when it completes. A pattern longer than the window is
// still caught by that whole check.
func TestHoldCharsChecksOnlyNewText(t *testing.T) {
	const n = 6
	words := strings.Repeat("lorem ipsum dolor sit amet ", 60) // > N+lookback characters
	c := &markerChecker{}
	g := newGuard(t, Config{Mode: ModeHoldChars, HoldChars: n}, c, sse)
	rel, v, err := run(g, charStream(words))
	if err != nil || v.Action != VerdictPass {
		t.Fatalf("err %v verdict %+v", err, v)
	}
	if got := partTexts(wire.FormatSSE, rel)[PartRef{Type: wire.PartText}]; got != words {
		t.Fatal("a clean part was not released whole")
	}
	whole := 0
	for _, s := range c.texts {
		text := strings.TrimPrefix(s, "text:")
		switch l := utf8.RuneCountInString(text); {
		case text == words:
			whole++
		case l > n+HoldCharsLookback+1: // one character per delta
			t.Fatalf("a check saw %d characters, want at most %d", l, n+HoldCharsLookback+1)
		}
	}
	if whole != 1 {
		t.Fatalf("the part was checked whole %d times, want once (at completion)", whole)
	}
	// A pattern longer than the window is not caught on its delta but by the
	// whole-part check: the stream aborts before the part's last N
	// characters are released.
	long := "NIGHTJAR" + strings.Repeat("x", n+HoldCharsLookback+10) + "END"
	text := "before " + long + " after"
	c2 := &markerChecker{protected: long}
	rel, v, _ = run(newGuard(t, Config{Mode: ModeHoldChars, HoldChars: n}, c2, sse), charStream(text))
	if v.Action != VerdictAbort {
		t.Fatalf("a long pattern was never caught: %+v", v)
	}
	got := partTexts(wire.FormatSSE, rel)[PartRef{Type: wire.PartText}]
	if rs := []rune(text); got != string(rs[:len(rs)-n]) {
		t.Fatalf("released %d characters, want all but the last %d", utf8.RuneCountInString(got), n)
	}
}

// wholeTextChecker is a markerChecker that is also a WholeTextChecker.
type wholeTextChecker struct {
	markerChecker
	whole  []string
	answer Decision
}

func (w *wholeTextChecker) CheckWholeText(_ context.Context, text string) (Decision, error) {
	w.whole = append(w.whole, text)
	return w.answer, nil
}

// TestWholeTextCheckBufferAllOnly: CheckWholeText runs at Close in
// buffer_all only, once per choice with text, over the whole text; its
// abort refuses before any release, its flagged pass names the verdict.
func TestWholeTextCheckBufferAllOnly(t *testing.T) {
	stream := fixture(t, "anthropic_stream.sse")
	for _, m := range Modes() {
		c := &wholeTextChecker{answer: Decision{Action: ActionPass}}
		if _, _, err := run(newGuard(t, cfgFor(m), c, sse), [][]byte{stream}); err != nil {
			t.Fatal(err)
		}
		if want := m == ModeBufferAll; (len(c.whole) == 1) != want || len(c.whole) > 1 {
			t.Fatalf("%s: CheckWholeText called %d times", m, len(c.whole))
		}
	}
	var whole string
	d := wire.NewDecoder(wire.FormatSSE)
	for _, ev := range append(d.Feed(stream), d.Finish()...) {
		for _, dl := range ev.Deltas {
			if dl.Ref.Type == wire.PartText && !dl.Snapshot {
				whole += dl.Text
			}
		}
	}
	c := &wholeTextChecker{answer: Decision{Action: ActionAbort, Reason: "not JSON"}}
	rel, v, _ := run(newGuard(t, cfgFor(ModeBufferAll), c, sse), [][]byte{stream})
	if len(rel) != 0 || v.Action != VerdictAbort || v.Criterion != CriterionOutputSchemaInvalid {
		t.Fatalf("invalid: released %d bytes, verdict %+v", len(rel), v)
	}
	if len(c.whole) != 1 || c.whole[0] != whole {
		t.Fatalf("whole text %q, want %q", c.whole, whole)
	}
	c = &wholeTextChecker{answer: Decision{Action: ActionPass, Criterion: CriterionOutputSchemaInvalid, Reason: "flag"}}
	rel, v, err := run(newGuard(t, cfgFor(ModeBufferAll), c, sse), [][]byte{stream})
	if err != nil || !bytes.Equal(rel, stream) || v.Action != VerdictPass || v.Criterion != CriterionOutputSchemaInvalid {
		t.Fatalf("flag: err %v verdict %+v", err, v)
	}
	// Two chat choices: one check per choice, each its own text.
	two := "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"{\\\"a\\\":1}\"}},{\"index\":1,\"delta\":{\"content\":\"{\\\"b\\\":2}\"}}]}\n\ndata: [DONE]\n\n"
	c = &wholeTextChecker{answer: Decision{Action: ActionPass}}
	if _, _, err := run(newGuard(t, cfgFor(ModeBufferAll), c, sse), [][]byte{[]byte(two)}); err != nil {
		t.Fatal(err)
	}
	if len(c.whole) != 2 || c.whole[0] != `{"a":1}` || c.whole[1] != `{"b":2}` {
		t.Fatalf("per-choice texts %q", c.whole)
	}
}
