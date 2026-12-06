package docextract

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

// bombs_r5_test.go - the v1.49 round-5 bomb fixtures (lane pdf, review of
// round 4). Each is one row of r5Fixtures and runs under the same ceilings
// as the round-4 set (runBombWithin); every one measured failing on the
// round-4 base (docs/handovers/lanes/claude-v149-r5-pdf-handback.md).

// streamsPDF is one page whose /Contents array names n distinct empty
// streams, each with the stream dictionary dict; extra objects follow.
func streamsPDF(n int, dict string, extra ...pdfObj) []byte {
	var b bytes.Buffer
	var refs strings.Builder
	b.WriteString("%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n")
	for k := 0; k < n; k++ {
		fmt.Fprintf(&refs, "%d 0 R ", 1000+k)
		fmt.Fprintf(&b, "%d 0 obj %s stream\n\nendstream endobj\n", 1000+k, dict)
	}
	fmt.Fprintf(&b, "3 0 obj << /Type /Page /Contents [%s] >> endobj\n", refs.String())
	for _, o := range extra {
		fmt.Fprintf(&b, "%d 0 obj %s endobj\n", o.num, o.body)
	}
	b.WriteString("trailer << /Root 1 0 R >>\n%%EOF\n")
	return b.Bytes()
}

// bombB1 (r5 B1): one /Filter array of a million names, shared by 100000
// distinct streams of one page's /Contents. Every element was resolved and
// collected before the filter-chain bound was checked, per stream, and the
// page's stream loop never ticked: hours, the deadline never read.
func bombB1() []byte {
	return streamsPDF(100000, "<< /Filter 5 0 R /Length 0 >>",
		pdfObj{num: 5, body: "[" + strings.Repeat("/AHx ", 1000000) + "]"})
}

// bombB1Parms (r5 B1): one filter, and a /DecodeParms array of 500000
// references, each the head of a 32-hop reference chain, shared by 100000
// streams: every element was resolved per stream (16 million hops each)
// though only the first can apply, and the clock was read once per 64
// streams.
func bombB1Parms() []byte {
	extra := []pdfObj{{num: 6, body: "[" + strings.Repeat("8 0 R ", 500000) + "]"}}
	for k := 8; k < 8+32; k++ {
		extra = append(extra, pdfObj{num: k, body: fmt.Sprintf("%d 0 R", k+1)})
	}
	extra = append(extra, pdfObj{num: 40, body: "<< /A 1 >>"})
	return streamsPDF(100000, "<< /Filter [/AHx] /DecodeParms 6 0 R /Length 0 >>", extra...)
}

// bombB2 (r5 B2): sixteen nested form XObjects, each frame holding just
// under the interpreter's per-frame value budget of operands when it draws
// the next form: the budget was per frame, and an outer frame's operands
// stay live while the inner one runs (17 frames of about 100 MB each).
func bombB2() []byte {
	// 3900 arrays of 255 numbers: about 995000 values, under the per-frame
	// budget of 1 Mi. "1" (not "0", which Go boxes for free) costs an
	// allocation per value.
	frame := strings.Repeat("["+strings.Repeat("1 ", 255)+"] ", 3900)
	const forms = 16
	objs := []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Resources << /XObject << /X 100 0 R >> >> /Contents 4 0 R >>"},
		{num: 4, body: "<< >>", data: []byte(frame + "/X Do BT (B2) Tj ET"), zip: true},
	}
	for k := 0; k < forms; k++ {
		next := ""
		if k+1 < forms {
			next = fmt.Sprintf("/Resources << /XObject << /X %d 0 R >> >>", 101+k)
		}
		objs = append(objs, pdfObj{num: 100 + k, body: "<< /Type /XObject /Subtype /Form " + next + " >>", data: []byte(frame + "/X Do"), zip: true})
	}
	return buildPDF("", objs, 1, "")
}

// bombObjRescan (r5 SF1): 100000 trailers, then 25 MB before the last
// object: the "obj" search was run again from each trailer's keyword, each
// run scanning the 25 MB, and charged one unit.
func bombObjRescan() []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	b.WriteString(strings.Repeat("trailer<<>>\n", 100000))
	b.Write(bytes.Repeat([]byte(" "), 25<<20))
	b.WriteString("\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n")
	b.WriteString("3 0 obj << /Type /Page /Contents 4 0 R >> endobj\n4 0 obj << /Length 15 >>\nstream\nBT (Page) Tj ET\nendstream endobj\n")
	b.WriteString("trailer << /Root 1 0 R >>\n%%EOF\n")
	return b.Bytes()
}

// r5FontCount is the inline fonts of bombN3Fonts: far past maxDocFonts.
const r5FontCount = 120000

// bombN3Fonts (r5 SF2, the r4 N3 fixture redone): inline font dictionaries
// that are NOT empty (an empty one lexes to a nil map, so every font had
// the same identity and one font was parsed: the r4 fixture passed without
// the font bound). Each font has its own /Differences encoding, so each
// would build its own byte table, and shows code 0, which only its own
// encoding maps.
func bombN3Fonts() []byte {
	var fonts, content strings.Builder
	for k := 0; k < r5FontCount; k++ {
		fmt.Fprintf(&fonts, "/F%d<</Encoding<</Differences[0/a]>>>>", k)
		fmt.Fprintf(&content, "/F%d 1 Tf<00>Tj ", k)
	}
	return onePage("<< /Font << "+fonts.String()+" >> >>", []byte("BT "+content.String()+"ET"))
}

// r5Fixtures are the round-5 fixtures.
var r5Fixtures = []bombFixture{
	{name: "pdf shared filter array (B1)", format: FormatPDF, build: bombB1},
	{name: "pdf shared decode parms (B1)", format: FormatPDF, build: bombB1Parms},
	{name: "pdf nested form operands (B2)", format: FormatPDF, build: bombB2, deadline: 10 * time.Second, heap: 160 << 20},
	{name: "pdf obj rescan per trailer (SF1)", format: FormatPDF, build: bombObjRescan, deadline: time.Second, check: func(t *testing.T, res Result) {
		if res.Status != StatusRead || !strings.Contains(res.Text, "Page") {
			t.Errorf("got %s/%s %q, want the page read", res.Status, res.Reason, res.Text)
		}
	}},
	{name: "pdf distinct inline fonts (SF2)", format: FormatPDF, build: bombN3Fonts, deadline: 10 * time.Second, check: func(t *testing.T, res Result) {
		// Fonts past the bound have no mapping: their glyphs are undecoded,
		// so the read is partial (glyphs) with at most maxDocFonts "a"s.
		if res.Status != StatusPartial || res.Reason != ReasonGlyphs || strings.Count(res.Text, "a") > maxDocFonts {
			t.Errorf("got %s/%s with %d glyphs mapped, want partial/glyphs and at most %d", res.Status, res.Reason, strings.Count(res.Text, "a"), maxDocFonts)
		}
	}},
}

// TestR5BombFixturesUnderCeilings runs every round-5 fixture under the
// memory ceiling and its time bound.
func TestR5BombFixturesUnderCeilings(t *testing.T) {
	for _, f := range r5Fixtures {
		t.Run(f.name, func(t *testing.T) {
			data := f.build()
			if len(data) > DefaultMaxInputBytes {
				t.Fatalf("fixture is %d MiB, over the input bound", len(data)>>20)
			}
			ceiling := uint64(bombHeapCeiling)
			if f.heap > 0 {
				ceiling = f.heap
			}
			res := runBombWithin(t, f.format, data, f.deadline, ceiling)
			if f.check != nil {
				f.check(t, res)
			}
		})
	}
}
