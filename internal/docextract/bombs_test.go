package docextract

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// bombs_test.go - the v1.49 round-3 memory and CPU bomb fixtures (lane
// files, B1, B2, S1). Each builds a small file whose naive read would
// allocate gigabytes or spin for minutes, and pins that the read stays
// within a bounded allocation and wall time.

// allocBound is the most a bomb read may allocate in total: the input is a
// few MiB, the decompressed bound 64 MiB, so a read past this is amplifying.
const allocBound = 256 << 20

// allocated runs f and returns the bytes it allocated (TotalAlloc delta).
func allocated(f func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// extractWithin runs Extract and fails if it allocates more than allocBound
// or takes longer than wall.
func extractWithin(t *testing.T, data []byte, lim Limits, wall time.Duration) Result {
	t.Helper()
	var res Result
	start := time.Now()
	n := allocated(func() { res = Extract(Input{Data: data, Format: FormatPDF}, lim) })
	if took := time.Since(start); took > wall {
		t.Errorf("Extract took %s, want under %s (status %s/%s)", took, wall, res.Status, res.Reason)
	}
	if n > allocBound {
		t.Errorf("Extract allocated %d MiB, want under %d MiB (status %s/%s)", n>>20, allocBound>>20, res.Status, res.Reason)
	}
	return res
}

// TestPDFContentArrayBomb (B1): a page whose /Contents array names one
// 8 MiB stream 200 times. The streams were concatenated into one buffer
// (1.6 GB; at the default bound, 60 MiB x 1000 = 60 GB), the cached stream
// charged against the decompressed bound once. Now each stream is
// interpreted in turn, a repeated one once.
func TestPDFContentArrayBomb(t *testing.T) {
	refs := strings.TrimSpace(strings.Repeat("4 0 R ", 200))
	content := append([]byte("BT /F1 12 Tf (Bomb) Tj ET "), bytes.Repeat([]byte(" "), 8<<20)...)
	data := buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Resources << /Font << /F1 5 0 R >> >> /Contents [" + refs + "] >>"},
		{num: 4, body: "<< >>", data: content, zip: true},
		{num: 5, body: "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"},
	}, 1, "")
	res := extractWithin(t, data, Limits{}, 5*time.Second)
	if res.Status != StatusRead || strings.Count(res.Text, "Bomb") != 1 {
		t.Fatalf("got %s/%s %q, want the one stream read once", res.Status, res.Reason, res.Text)
	}
}

// TestPDFContentArraySplitsTokens: the streams of one page's /Contents
// array may split the content only between tokens, so an operand in one
// stream and its operator in the next still read (the interpreter state is
// carried across the streams).
func TestPDFContentArraySplitsTokens(t *testing.T) {
	data := buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Resources << /Font << /F1 7 0 R >> >> /Contents [4 0 R 5 0 R 6 0 R] >>"},
		{num: 4, body: "<< >>", data: []byte("BT /F1 12")},
		{num: 5, body: "<< >>", data: []byte("Tf (Split)"), zip: true},
		{num: 6, body: "<< >>", data: []byte("Tj ET")},
		{num: 7, body: "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"},
	}, 1, "")
	res := Extract(Input{Data: data, Format: FormatPDF}, Limits{})
	if res.Status != StatusRead || !strings.Contains(res.Text, "Split") {
		t.Fatalf("got %s/%s %q, want Split read", res.Status, res.Reason, res.Text)
	}
}

// cmapFontPDF is a one-page PDF whose font F1 has the ToUnicode CMap cmap
// and whose content shows shown (a literal string's bytes).
func cmapFontPDF(cmap string, shown []byte) []byte {
	var content bytes.Buffer
	content.WriteString("BT /F1 12 Tf <")
	content.WriteString(hex.EncodeToString(shown))
	content.WriteString("> Tj ET")
	return buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"},
		{num: 4, body: "<< >>", data: content.Bytes(), zip: true},
		{num: 5, body: "<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /ToUnicode 6 0 R >>"},
		{num: 6, body: "<< >>", data: []byte(cmap), zip: true},
	}, 1, "")
}

// hugeDst is a CMap destination of n bytes (UTF-16BE 'A's).
func hugeDst(n int) string { return "<" + strings.Repeat("0041", n/2) + ">" }

// TestPDFCMapDestinationBomb (B2): a ToUnicode CMap mapping one code (by
// bfchar, or across a bfrange) to a 256 KiB destination, shown 2000 times:
// the decode built the whole 750 MiB string before the char bound cut it,
// and a bfrange copied its destination per code. A destination over the
// specification's 512 bytes now maps nothing, and the decode stops at the
// char room.
func TestPDFCMapDestinationBomb(t *testing.T) {
	space := "1 begincodespacerange <0000> <FFFF> endcodespacerange "
	codes := bytes.Repeat([]byte{0, 1}, 2000)
	for _, c := range []struct{ name, cmap string }{
		{"bfchar", space + "1 beginbfchar <0001> " + hugeDst(256<<10) + " endbfchar"},
		{"bfrange", space + "1 beginbfrange <0000> <00FF> " + hugeDst(256<<10) + " endbfrange"},
		{"bfrange array", space + "1 beginbfrange <0000> <0001> [<0041> " + hugeDst(256<<10) + "] endbfrange"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := extractWithin(t, cmapFontPDF(c.cmap, codes), Limits{}, 5*time.Second)
			if res.Status == StatusRead {
				t.Fatalf("got a full read (%d bytes), want the oversized mapping unread", len(res.Text))
			}
		})
	}
}

// TestPDFDecodeStopsAtTheCharRoom (B2): a well-formed mapping of one code to
// a 256-byte destination shown 100000 times reads up to the char bound and
// no further: the decode is given the room left.
func TestPDFDecodeStopsAtTheCharRoom(t *testing.T) {
	cmap := "1 begincodespacerange <0000> <FFFF> endcodespacerange 1 beginbfchar <0001> " + hugeDst(256) + " endbfchar"
	codes := bytes.Repeat([]byte{0, 1}, 100000)
	res := extractWithin(t, cmapFontPDF(cmap, codes), Limits{MaxChars: 4096}, 5*time.Second)
	if res.Status != StatusPartial || res.Reason != ReasonChars || len(res.Text) > 4096 {
		t.Fatalf("got %s/%s with %d bytes, want partial/chars within 4096", res.Status, res.Reason, len(res.Text))
	}
}

// TestPDFCMapManyRangesIsFast (B2): 16384 bfranges and a million shown codes
// no range maps: each code scanned every range (16 billion comparisons, no
// tick). Ranges are now binary-searched and the decode ticks.
func TestPDFCMapManyRangesIsFast(t *testing.T) {
	var b strings.Builder
	b.WriteString("1 begincodespacerange <0000> <FFFF> endcodespacerange ")
	for k := 0; k < 16; k++ {
		fmt.Fprintf(&b, "%d beginbfrange ", 1024)
		for i := 0; i < 1024; i++ {
			code := 2 * (k*1024 + i)
			fmt.Fprintf(&b, "<%04X> <%04X> <0041> ", code, code)
		}
		b.WriteString("endbfrange ")
	}
	codes := bytes.Repeat([]byte{0xFF, 0xFF}, 1<<20)
	res := extractWithin(t, cmapFontPDF(b.String(), codes), Limits{}, 4*time.Second)
	if res.Status == StatusRead {
		t.Fatalf("got a full read, want the unmapped glyphs reported")
	}
}

// TestCMapRangeLookup pins the binary-searched lookup against the
// declaration order: overlapping ranges keep the one with the lower low
// code, the first declared on a tie.
func TestCMapRangeLookup(t *testing.T) {
	cm := parseToUnicode([]byte("1 begincodespacerange <00> <FF> endcodespacerange "+
		"3 beginbfrange <10> <1F> <0061> <05> <12> <0041> <05> <06> <0030> endbfrange "+
		"1 beginbfchar <11> <007A> endbfchar"), newMeter(Limits{Deadline: time.Now().Add(time.Hour)}.withDefaults()), new(maxDocCMapBytes))
	for _, c := range []struct {
		code uint32
		want string
		ok   bool
	}{
		{0x05, "A", true},
		{0x06, "B", true},
		{0x12, "N", true},
		{0x13, "d", true},
		{0x1F, "p", true},
		{0x11, "z", true},
		{0x04, "", false},
		{0x20, "", false},
	} {
		var sb strings.Builder
		ok := cm.lookup(c.code, 1, &sb)
		if ok != c.ok || sb.String() != c.want {
			t.Errorf("code %#x: got %q %v, want %q %v", c.code, sb.String(), ok, c.want, c.ok)
		}
	}
}

// TestPDFInlineFontParsedOnce (S1): a page selecting an inline font
// dictionary with a large Differences array 50000 times parses it once.
func TestPDFInlineFontParsedOnce(t *testing.T) {
	var diffs strings.Builder
	for i := 0; i < 4096; i++ {
		fmt.Fprintf(&diffs, "%d /space ", 128+i%128)
	}
	content := strings.Repeat("/F1 12 Tf ", 50000) + "BT (Inline) Tj ET"
	data := buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /Encoding << /Differences [" + diffs.String() + "] >> >> >> >> /Contents 4 0 R >>"},
		{num: 4, body: "<< >>", data: []byte(content), zip: true},
	}, 1, "")
	res := extractWithin(t, data, Limits{}, 4*time.Second)
	if !strings.Contains(res.Text, "Inline") {
		t.Fatalf("got %s/%s %q, want Inline read", res.Status, res.Reason, res.Text)
	}
}

// TestPDFPredictorRowOverData (S1): a PNG predictor declaring 1<<20 columns
// of 32 16-bit colours (a 64 MiB row) over a few bytes allocates no row.
func TestPDFPredictorRowOverData(t *testing.T) {
	data := buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Contents [" + strings.TrimSpace(strings.Repeat("4 0 R 5 0 R ", 1)) + "] >>"},
		{num: 4, body: "<< /DecodeParms << /Predictor 12 /Colors 32 /BitsPerComponent 16 /Columns 1048576 >> >>", data: []byte("BT ET"), zip: true},
		{num: 5, body: "<< /DecodeParms << /Predictor 12 /Colors 32 /BitsPerComponent 16 /Columns 1048576 >> >>", data: []byte("BT ET "), zip: true},
	}, 1, "")
	n := allocated(func() { Extract(Input{Data: data, Format: FormatPDF}, Limits{}) })
	if n > 16<<20 {
		t.Fatalf("allocated %d MiB, want no row buffer for a row the data cannot hold", n>>20)
	}
}

// peakHeap runs f and returns the largest live heap a sampler saw while it
// ran.
func peakHeap(f func()) uint64 {
	runtime.GC()
	var peak uint64
	done := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapAlloc)
			select {
			case <-done:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	f()
	close(done)
	<-sampled
	return peak
}

// TestPDFOperandArraysBomb: a content stream of number arrays never followed
// by an operator: the operand stack held every array, each "0 " of input
// building a boxed value (4096 arrays of 4096 numbers: about 400 MiB live).
// The interpreter's value budget bounds what it holds between operators.
func TestPDFOperandArraysBomb(t *testing.T) {
	content := bytes.Repeat([]byte("["+strings.Repeat("0 ", 4096)+"] "), 4096)
	data := buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Contents 4 0 R >>"},
		{num: 4, body: "<< >>", data: content, zip: true},
	}, 1, "")
	runtime.GC()
	now := time.Now()
	lim := Limits{Deadline: now.Add(time.Minute)}
	if peak := peakHeap(func() { Extract(Input{Data: data, Format: FormatPDF}, lim) }); peak > 160<<20 {
		t.Fatalf("live heap peaked at %d MiB, want under 160 MiB", peak>>20)
	}
}

// TestPDFIndexValuesBomb: objects of number arrays the index would keep,
// tens of bytes of values per two bytes of input, stop the read as too large
// (objects) once the index's value budget is spent.
func TestPDFIndexValuesBomb(t *testing.T) {
	var objs []pdfObj
	objs = append(objs, pdfObj{num: 1, body: "<< /Type /Catalog >>"})
	arr := "[" + strings.Repeat("0 ", 1<<16) + "]"
	for i := 0; i < 64; i++ {
		objs = append(objs, pdfObj{num: 100 + i, body: arr})
	}
	// The bound under test is the index's value budget, not the clock: a
	// deadline far off, so a slow machine (the race detector: 2 s here
	// against 0.24 s without it) still reaches the budget.
	res := Extract(Input{Data: buildPDF("", objs, 1, ""), Format: FormatPDF}, Limits{Deadline: time.Now().Add(time.Minute)})
	if res.Status != StatusTooLarge || res.Reason != ReasonObjects {
		t.Fatalf("got %s/%s, want too_large/objects", res.Status, res.Reason)
	}
}

// TestTickWeighsLargeSteps (S1): a step charging many units reads the clock
// at once, however few steps were taken.
func TestTickWeighsLargeSteps(t *testing.T) {
	start := time.Unix(1000, 0)
	clock := start
	o := newOut(Limits{Now: func() time.Time { return clock }, Deadline: start.Add(time.Second)}.withDefaults())
	if !o.tick() {
		t.Fatal("first tick before the deadline stopped")
	}
	clock = start.Add(2 * time.Second)
	if o.tickN(64) {
		t.Fatal("a 64-unit step past the deadline did not read the clock")
	}
	if o.partial != ReasonTime {
		t.Fatalf("partial %q, want time", o.partial)
	}
}
