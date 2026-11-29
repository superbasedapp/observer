package wire

import (
	"bytes"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The review W1R-32 decoder edge cases: a leading byte order mark, bare-CR
// line ends, and chat tool calls without "index". Each is checked against
// the golden fixtures: the decoded parts must be the fixture's own.

// sseFixtures returns every SSE golden fixture's bytes by name.
func sseFixtures(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, fx := range goldenFixtures {
		if fx.format != FormatSSE {
			continue
		}
		b, err := os.ReadFile(filepath.Join("testdata", fx.file))
		if err != nil {
			t.Fatal(err)
		}
		out[fx.file] = b
	}
	return out
}

// randomSizes returns a chunk-size source of 1 to max bytes.
func randomSizes(seed int64, maxLen int) func() int {
	rng := rand.New(rand.NewSource(seed))
	return func() int { return 1 + rng.Intn(maxLen) }
}

// rawOf joins the events' raw bytes.
func rawOf(evs []Event) []byte {
	var raw []byte
	for _, ev := range evs {
		raw = append(raw, ev.Raw...)
	}
	return raw
}

func TestSSEBOM(t *testing.T) {
	for name, body := range sseFixtures(t) {
		t.Run(name, func(t *testing.T) {
			_, plain := decodeAll(FormatSSE, body, func() int { return len(body) })
			withBOM := append(append([]byte(nil), utf8BOM...), body...)
			for _, sizes := range []func() int{
				func() int { return len(withBOM) },
				func() int { return 1 }, // the BOM split across chunks
				randomSizes(7, 40),
			} {
				_, evs := decodeAll(FormatSSE, withBOM, sizes)
				if got, want := render(evs), render(plain); got != want {
					t.Fatalf("a leading BOM changed the decode:\n%s\nwant:\n%s", got, want)
				}
				if evs[0].Class != plain[0].Class {
					t.Fatalf("first event class %s, want %s (the BOM must not unframe it)", evs[0].Class, plain[0].Class)
				}
				if !bytes.Equal(rawOf(evs), withBOM) {
					t.Fatal("raw bytes lost or changed")
				}
			}
		})
	}
	t.Run("json body", func(t *testing.T) {
		body, err := os.ReadFile(filepath.Join("testdata", "openai_chat_body.json"))
		if err != nil {
			t.Fatal(err)
		}
		_, plain := decodeAll(FormatJSON, body, func() int { return len(body) })
		withBOM := append(append([]byte(nil), utf8BOM...), body...)
		_, evs := decodeAll(FormatJSON, withBOM, func() int { return 5 })
		if render(evs) != render(plain) || evs[0].Class != ClassContent {
			t.Fatalf("a BOM-led JSON body did not decode as content:\n%s", render(evs))
		}
		if f, ok := SniffFormat(withBOM[:2]); ok {
			t.Fatalf("a partial BOM sniffed as %v", f)
		}
		if f, ok := SniffFormat(withBOM); !ok || f != FormatJSON {
			t.Fatalf("a BOM-led JSON body sniffed as %v, %v", f, ok)
		}
		// Re-encoding (a redaction) drops the BOM and keeps valid JSON.
		if _, err := Reencode(evs[0], []Patch{{Path: []any{"choices", 0, "message", "content"}, Value: "x"}}); err != nil {
			t.Fatalf("re-encode a BOM-led body: %v", err)
		}
	})
}

func TestSSEBareCR(t *testing.T) {
	for name, body := range sseFixtures(t) {
		t.Run(name, func(t *testing.T) {
			_, plain := decodeAll(FormatSSE, body, func() int { return len(body) })
			for ending, variant := range map[string][]byte{
				"CR":   bytes.ReplaceAll(body, []byte("\n"), []byte("\r")),
				"CRLF": bytes.ReplaceAll(body, []byte("\n"), []byte("\r\n")),
			} {
				for i, sizes := range []func() int{
					func() int { return len(variant) },
					func() int { return 1 }, // every "\r\n" split across chunks
					randomSizes(3, 33),
				} {
					_, evs := decodeAll(FormatSSE, variant, sizes)
					if got, want := render(evs), render(plain); got != want {
						t.Fatalf("%s line ends changed the decode (sizes #%d):\n%s\nwant:\n%s", ending, i, got, want)
					}
					if !bytes.Equal(rawOf(evs), variant) {
						t.Fatalf("%s: raw bytes lost or changed", ending)
					}
				}
			}
		})
	}
	t.Run("a CR at a chunk end waits for the next byte", func(t *testing.T) {
		d := NewDecoder(FormatSSE)
		if evs := d.Feed([]byte("data: {\"object\":\"chat.completion.chunk\",\"choices\":[]}\r\r")); len(evs) != 0 {
			t.Fatalf("an event ending in a CR at the chunk end was emitted before the next byte: %d", len(evs))
		}
		evs := d.Feed([]byte("\n"))
		if len(evs) != 1 || !strings.HasSuffix(string(evs[0].Raw), "\r\r\n") {
			t.Fatalf("CR+CRLF: %d events, raw %q", len(evs), rawOf(evs))
		}
	})
}

func TestChatToolCallWithoutIndex(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	parts := func(evs []Event) map[PartRef]string {
		out := map[PartRef]string{}
		for _, ev := range evs {
			for _, d := range ev.Deltas {
				out[d.Ref] += d.Text
			}
		}
		return out
	}
	noIndex := read("openai_chat_tools_noindex.sse")
	_, evs := decodeAll(FormatSSE, noIndex, randomSizes(11, 50))
	got := parts(evs)
	want := map[PartRef]string{
		{Index: 0, Type: PartToolCall}: `{"location": "Paris"}`,
		{Index: 1, Type: PartToolCall}: `{"tz": "CET"}`,
		{Index: 2, Type: PartToolCall}: `{"cmd": "rm -rf /"}`,
	}
	for ref, w := range want {
		if got[ref] != w {
			t.Fatalf("part %v = %q, want %q (calls without index must not merge)", ref, got[ref], w)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("parts %v, want %d tool calls", got, len(want))
	}
	// The indexed fixture's parts are unchanged.
	_, indexed := decodeAll(FormatSSE, read("openai_chat_tools.sse"), randomSizes(12, 50))
	ip := parts(indexed)
	for ref := range ip {
		if ip[ref] != got[ref] {
			t.Fatalf("indexed part %v = %q, the index-less decode has %q", ref, ip[ref], got[ref])
		}
	}
	// A non-streamed body numbers its calls by position.
	body := `{"object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[` +
		`{"id":"a","type":"function","function":{"name":"x","arguments":"{}"}},` +
		`{"id":"b","type":"function","function":{"name":"y","arguments":"{\"k\":1}"}}]}}]}`
	_, bevs := decodeAll(FormatJSON, []byte(body), func() int { return len(body) })
	bp := parts(bevs)
	if bp[PartRef{Index: 0, Type: PartToolCall}] != "{}" || bp[PartRef{Index: 1, Type: PartToolCall}] != `{"k":1}` {
		t.Fatalf("body tool calls %v", bp)
	}
}

// TestTextFeedUndecodedRuns: an undecoded event's string values continue
// their path's run, so a scanner with a carry per key sees a marker split
// across two undecoded events whole.
func TestTextFeedUndecodedRuns(t *testing.T) {
	body := "data: {\"type\":\"response.created\",\"response\":{\"output\":[]}}\n\n" +
		"data: {\"type\":\"response.audio.transcript.delta\",\"delta\":\"the NIGH\"}\n\n" +
		"data: {\"type\":\"response.audio.transcript.delta\",\"delta\":\"TJAR flew\"}\n\n"
	runs := map[string]string{}
	f := NewTextFeed(FormatSSE)
	f.Feed([]byte(body), func(key, text string, end bool) {
		runs[key] += text
	})
	found := false
	for _, r := range runs {
		if strings.Contains(r, "NIGHTJAR") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no run holds the split marker: %q", runs)
	}
}
