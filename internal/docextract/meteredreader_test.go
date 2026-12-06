package docextract

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// meteredreader_test.go - the v1.49 gate fix (lane files): the third-party
// tokenizers (encoding/xml, x/net/html) pull their input through the meter,
// so one token of megabytes is seen by the clock and the held bound while
// it is built, not weighed after it was built whole. On the gate box a 60 MB
// character-data token ran 8.5 s past the deadline under the race detector
// (0.5 s without it) and its decoder buffer took the read's live heap past
// the 200 MiB ceiling.

// tokenizerRows is one reader per third-party tokenizer, each walking data
// that is one token.
var tokenizerRows = []struct {
	name string
	data func(body string) []byte
	walk func(data []byte, o *out) error
}{
	{"xml character data", func(b string) []byte { return []byte("<a>" + b + "</a>") }, func(d []byte, o *out) error { return walkXML(d, o, xmlHandler{}) }},
	{"html tag", func(b string) []byte { return []byte(`<p data-a="` + b + `">t</p>`) }, htmlText},
}

// TestClockReadInsideAToken: walking one 3 MiB token reads the clock about
// once per pullChunk pulled, not once per token.
func TestClockReadInsideAToken(t *testing.T) {
	const size = 3 << 20 // under the HTML tokenizer's 4 MiB token bound
	body := strings.Repeat("x", size)
	for _, r := range tokenizerRows {
		t.Run(r.name, func(t *testing.T) {
			reads := 0
			lim := Limits{Deadline: time.Now().Add(time.Hour)}
			lim.Now = func() time.Time { reads++; return time.Now() }
			o := newOut(lim.withDefaults())
			// The html row's attribute value is text: the char bound may
			// stop it after the token was read, which is not this test's.
			if err := r.walk(r.data(body), o); err != nil && o.partial != ReasonChars {
				t.Fatalf("walk: %v (%q)", err, o.partial)
			}
			if want := size / pullChunk / 2; reads < want {
				t.Fatalf("the clock was read %d times walking one %d MiB token, want at least %d", reads, size>>20, want)
			}
		})
	}
}

// TestHeldBoundInsideAToken: a token larger than the held bound is stopped
// (ReasonBytes) while the tokenizer builds it, so its buffer never grows
// to the token's size.
func TestHeldBoundInsideAToken(t *testing.T) {
	const size = 40 << 20
	body := strings.Repeat("x", size)
	for _, r := range tokenizerRows {
		t.Run(r.name, func(t *testing.T) {
			data := r.data(body)
			o := newOut(Limits{Deadline: time.Now().Add(time.Hour), MaxHeldBytes: 4 << 20}.withDefaults())
			var err error
			peak := peakHeapDelta(func() { err = r.walk(data, o) })
			if !errors.Is(err, errStop) || o.partial != ReasonBytes {
				t.Fatalf("got %v (%q), want the held bound to stop the walk", err, o.partial)
			}
			if peak > 24<<20 {
				t.Fatalf("live heap rose %d MiB walking a token under a 4 MiB held bound, want under 24 MiB", peak>>20)
			}
		})
	}
}
