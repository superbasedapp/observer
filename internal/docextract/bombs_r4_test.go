package docextract

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// bombs_r4_test.go - the v1.49 round-4 bomb fixtures (lane pdf). Two
// classes: a value copied per reference (one buffer materialised again for
// every reference to it, or every offset naming it), and a loop the clock
// never sees. Every fixture is one row of bombFixtures, and
// TestBombFixturesUnderCeilings runs each under the memory ceiling and the
// time bound.

// Ceilings every bomb fixture is held to: the live heap the read adds at its
// peak (the input is not counted) and the wall time (the default deadline
// plus slack for a loaded test machine).
const (
	bombHeapCeiling = 200 << 20
	bombSlack       = 2 * time.Second * raceSlowdown
	bombWallCeiling = DefaultFileTime + bombSlack
	// bombDeadlineSlack is the overrun a fixture with its own short
	// deadline may show: one bounded step past the clock read (widened
	// under the race detector, race_on_test.go).
	bombDeadlineSlack = 250 * time.Millisecond * raceSlowdown
)

// bombFixture is one adversarial file.
type bombFixture struct {
	name   string
	format Format
	build  func() []byte
	// deadline, when set, is the read's own time bound in place of the
	// default (a fixture for a loop the clock never saw runs under a short
	// one, so a loop that does not tick overruns it visibly); the wall
	// ceiling is then the deadline plus bombDeadlineSlack.
	deadline time.Duration
	// heap, when set, is a tighter memory ceiling than bombHeapCeiling,
	// for a fixture whose bug was an amplification under it.
	heap uint64
	// check, when set, pins the outcome beyond the bounds.
	check func(t *testing.T, res Result)
}

// peakHeapDelta runs f and returns the largest live heap a sampler saw
// above the heap live before it ran.
func peakHeapDelta(f func()) uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	base := m.HeapAlloc
	peak := peakHeap(f)
	if peak < base {
		return 0
	}
	return peak - base
}

// runBombWithin extracts data under a deadline of d from the start (0: the
// default limits) and fails the test past the heap ceiling or a wall ceiling
// of that deadline plus slack.
func runBombWithin(t *testing.T, format Format, data []byte, d time.Duration, ceiling uint64) Result {
	t.Helper()
	var res Result
	lim := Limits{}
	wall := bombWallCeiling
	if d > 0 {
		wall = d + bombDeadlineSlack
	}
	runtime.GC()
	start := time.Now()
	if d > 0 {
		lim.Deadline = start.Add(d)
	}
	peak := peakHeapDelta(func() { res = Extract(Input{Data: data, Format: format}, lim) })
	took := time.Since(start)
	t.Logf("%s/%s in %s, live heap rose %d MiB", res.Status, res.Reason, took.Round(time.Millisecond), peak>>20)
	if took > wall {
		t.Errorf("took %s, want under %s (status %s/%s)", took, wall, res.Status, res.Reason)
	}
	if peak > ceiling {
		t.Errorf("live heap rose %d MiB, want under %d MiB (status %s/%s)", peak>>20, ceiling>>20, res.Status, res.Reason)
	}
	return res
}

// stmBombPDF is a PDF whose objects 1-3 (catalog, pages, page) are direct
// and whose object stream 4 holds header (the "num off" pairs) and body at
// /First, Flate-compressed. extra objects follow.
func stmBombPDF(n int, header string, body []byte, extra ...pdfObj) []byte {
	content := append([]byte(header), body...)
	objs := []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page >>"},
		{num: 4, body: fmt.Sprintf("<< /Type /ObjStm /N %d /First %d >>", n, len(header)), data: content, zip: true},
	}
	return buildPDF("", append(objs, extra...), 1, "")
}

// bombN1 (r4 N1): an object stream naming 200000 objects at one offset,
// where a 60 MB string lies. Each pair lexed a fresh copy of the string and
// the index kept every one (12 TB); the value budget counted one token each
// and the loop never read the clock.
func bombN1() []byte {
	var h strings.Builder
	for k := 0; k < 200000; k++ {
		fmt.Fprintf(&h, "%d 0 ", 100+k)
	}
	body := append([]byte("(\\"), bytes.Repeat([]byte("a"), 60<<20)...)
	body = append(body, ')')
	return stmBombPDF(200000, h.String(), body)
}

// bombN2 (r4 N2): 64 trailers nested inside each other's literal strings
// over 30 MB of padding. Each trailer's value was kept, and the scan resumed
// right after its keyword, so the next trailer inside it was lexed (and its
// copy kept) again: 64 x 30 MB.
func bombN2() []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n3 0 obj << /Type /Page >> endobj\n")
	for i := 0; i < 64; i++ {
		b.WriteString("trailer << /Root 1 0 R /P (\\")
	}
	b.Write(bytes.Repeat([]byte("p"), 30<<20))
	for i := 0; i < 64; i++ {
		b.WriteString(") >>")
	}
	b.WriteString("\n%%EOF\n")
	return b.Bytes()
}

// bombN3 (r4 N3): a page whose resources name 1000000 distinct inline font
// dictionaries, each selected once: a 1 KiB byte table was kept per font
// (1 GB live).
func bombN3() []byte {
	const n = 1000000
	var fonts, content strings.Builder
	for k := 0; k < n; k++ {
		fmt.Fprintf(&fonts, "/F%d<<>>", k)
		fmt.Fprintf(&content, "/F%d 1 Tf ", k)
	}
	content.WriteString("BT (Fonts) Tj ET")
	page := "<< /Type /Page /Resources << /Font << " + fonts.String() + " >> >> /Contents 4 0 R >>"
	return buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: page},
		{num: 4, body: "<< >>", data: []byte(content.String()), zip: true},
	}, 1, "")
}

// annotsPDF is 2000 pages sharing one /Annots array of 4097 entries; annot
// builds entry k (a reference), extra objects follow. Object 5 is a 60 MB
// string of control bytes (nothing they decode to is text, so the char
// bound never stops the read), in an object stream.
func annotsPDF(annot func(k int) string, extra ...pdfObj) []byte {
	var kids, refs strings.Builder
	objs := []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
	}
	for p := 0; p < 2000; p++ {
		fmt.Fprintf(&kids, "%d 0 R ", 100000+p)
		objs = append(objs, pdfObj{num: 100000 + p, body: "<< /Type /Page /Annots 6 0 R >>"})
	}
	for k := 0; k < 4097; k++ {
		refs.WriteString(annot(k))
		refs.WriteByte(' ')
	}
	header := "5 0 "
	str := append([]byte("("), bytes.Repeat([]byte{0x01}, 60<<20)...)
	str = append(str, ')')
	objs = append(objs,
		pdfObj{num: 2, body: "<< /Type /Pages /Kids [" + kids.String() + "] /Count 2000 >>"},
		pdfObj{num: 4, body: fmt.Sprintf("<< /Type /ObjStm /N 1 /First %d >>", len(header)), data: append([]byte(header), str...), zip: true},
		pdfObj{num: 6, body: "[" + refs.String() + "]"},
	)
	return buildPDF("", append(objs, extra...), 1, "")
}

// bombN4 (r4 N4): every page's 4097 annotations are one annotation whose
// /Contents is the 60 MB control-byte string: the annotation loop neither
// ticked nor checked for a stop, and decoded the whole string each time
// (2000 x 4097 x 60 MB, never returning, holding a read slot).
func bombN4() []byte {
	return annotsPDF(func(int) string { return "7 0 R" }, pdfObj{num: 7, body: "<< /Contents 5 0 R >>"})
}

// bombN4Distinct: 4097 distinct annotations naming the same string.
func bombN4Distinct() []byte {
	var extra []pdfObj
	for k := 0; k < 4097; k++ {
		extra = append(extra, pdfObj{num: 200000 + k, body: "<< /Contents 5 0 R /V 5 0 R >>"})
	}
	return annotsPDF(func(k int) string { return fmt.Sprintf("%d 0 R", 200000+k) }, extra...)
}

// deflated compresses b.
func deflated(b []byte) []byte {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	_, _ = w.Write(b)
	_ = w.Close()
	return z.Bytes()
}

// rawStream is an indirect stream object whose data is already encoded
// under filters.
func rawStream(num int, dict string, data []byte) string {
	return fmt.Sprintf("%d 0 obj\n%s /Length %d >>\nstream\n%s\nendstream\nendobj\n", num, strings.TrimSuffix(strings.TrimSpace(dict), ">>"), len(data), data)
}

// onePage is a PDF of one page with resources res and content stream 4
// (data, Flate-compressed); extra objects follow.
func onePage(res string, content []byte, extra ...pdfObj) []byte {
	return buildPDF("", append([]pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Resources " + res + " /Contents 4 0 R >>"},
		{num: 4, body: "<< >>", data: content, zip: true},
	}, extra...), 1, "")
}

// bombObjStmOverlap (sweep, class 1): an object stream whose offsets name
// every byte of a 60 MB run of regular bytes: each lexed the rest of the run
// as a keyword, copying it.
func bombObjStmOverlap() []byte {
	const n = 100000
	var h strings.Builder
	for k := 0; k < n; k++ {
		fmt.Fprintf(&h, "%d %d ", 100+k, k)
	}
	return stmBombPDF(n, h.String(), bytes.Repeat([]byte("k"), 60<<20))
}

// bombIndexRelex (r4 S-a): object headers nested inside one another's
// arrays over a 30 MB string, ending in a syntax error: each header lexed
// to the error and failed, and the index charged only the three bytes its
// position moved (31 x 30 MB scanned, the clock never read).
func bombIndexRelex() []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	for i := 0; i < 31; i++ {
		fmt.Fprintf(&b, "%d 0 obj << /A [ ", 10+i)
	}
	b.WriteString("(")
	b.Write(bytes.Repeat([]byte("s"), 30<<20))
	b.WriteString(") <zz>\n%%EOF\n")
	return b.Bytes()
}

// bombManyCMaps (r4 S-b): 24 fonts, each with its own ToUnicode CMap of
// 131072 entries: every CMap was kept whole (each entry a map slot and a
// string, more than twice the CMap's own bytes).
func bombManyCMaps() []byte {
	var cm strings.Builder
	cm.WriteString("1 begincodespacerange <0000> <FFFF> endcodespacerange\n")
	for blk := 0; blk < 128; blk++ {
		cm.WriteString("1024 beginbfchar\n")
		for i := 0; i < 1024; i++ {
			fmt.Fprintf(&cm, "<%04X> <00410042>\n", blk*1024+i)
		}
		cm.WriteString("endbfchar\n")
	}
	var fonts, content strings.Builder
	var extra []pdfObj
	for f := 0; f < 24; f++ {
		fmt.Fprintf(&fonts, "/F%d %d 0 R ", f, 100+2*f)
		fmt.Fprintf(&content, "BT /F%d 1 Tf <0001> Tj ET ", f)
		extra = append(extra,
			pdfObj{num: 100 + 2*f, body: fmt.Sprintf("<< /Type /Font /Subtype /Type0 /Encoding /Identity-H /ToUnicode %d 0 R >>", 101+2*f)},
			pdfObj{num: 101 + 2*f, body: "<< >>", data: []byte(cm.String()), zip: true},
		)
	}
	return onePage("<< /Font << "+fonts.String()+">> >>", []byte(content.String()), extra...)
}

// bombA85Zeros (sweep, class 1): a Flate stream inflating to 60 MB of
// ASCII85 "z", each four zero bytes: the ASCII85 output (240 MB) was built
// before the decompressed bound saw it.
func bombA85Zeros() []byte {
	data := deflated(bytes.Repeat([]byte("z"), 60<<20))
	var b bytes.Buffer
	b.Write(onePage("<< >>", []byte("BT ET")))
	b.Truncate(bytes.LastIndex(b.Bytes(), []byte("trailer")))
	b.WriteString("3 0 obj << /Type /Page /Contents 9 0 R >> endobj\n")
	b.WriteString(rawStream(9, "<< /Filter [/FlateDecode /ASCII85Decode] >>", data))
	b.WriteString("trailer << /Root 1 0 R >>\n%%EOF\n")
	return b.Bytes()
}

// bombFailedFilter (sweep, class 1): 2000 pages name one stream that
// inflates 30 MB and then names an image filter, and a text stream: the
// failed decode was never kept, so every page inflated it again, and the
// decompressed bound stopped the read on the third page.
func bombFailedFilter() []byte {
	var kids strings.Builder
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n")
	b.WriteString("10 0 obj << /Length 15 >>\nstream\nBT (Page) Tj ET\nendstream\nendobj\n")
	for p := 0; p < 2000; p++ {
		fmt.Fprintf(&kids, "%d 0 R ", 100+p)
		fmt.Fprintf(&b, "%d 0 obj << /Type /Page /Contents [9 0 R 10 0 R] >> endobj\n", 100+p)
	}
	fmt.Fprintf(&b, "2 0 obj << /Type /Pages /Kids [%s] /Count 2000 >> endobj\n", kids.String())
	b.WriteString(rawStream(9, "<< /Filter [/FlateDecode /DCTDecode] >>", deflated(bytes.Repeat([]byte(" "), 30<<20))))
	b.WriteString("trailer << /Root 1 0 R >>\n%%EOF\n")
	return b.Bytes()
}

// bombSharedContent (sweep, class 1): 2000 pages share one content stream
// holding a 30 MB string with an escape (so each run copies it), and the
// page draws a form XObject holding the same 10000 times.
func bombSharedContent() []byte {
	content := append([]byte("BT /F1 1 Tf (\\"), bytes.Repeat([]byte("c"), 30<<20)...)
	content = append(content, []byte(") Tj ET "+strings.Repeat("/X Do ", 10000))...)
	var kids strings.Builder
	objs := []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 4, body: "<< >>", data: content, zip: true},
		{num: 5, body: "<< /Type /XObject /Subtype /Form >>", data: content[:len(content)-10000*len("/X Do ")], zip: true},
	}
	for p := 0; p < 2000; p++ {
		fmt.Fprintf(&kids, "%d 0 R ", 100+p)
		objs = append(objs, pdfObj{num: 100 + p, body: "<< /Type /Page /Contents 4 0 R >>"})
	}
	objs = append(objs, pdfObj{num: 2, body: "<< /Type /Pages /Kids [" + kids.String() + "] /Count 2000 /Resources << /XObject << /X 5 0 R >> >> >>"})
	return buildPDF("", objs, 1, "")
}

// bombSharedDifferences (sweep, class 2): 1000 fonts, each with its own
// encoding dictionary naming one Differences array of 1.5 million
// references, each the head of a 32-hop reference chain: the array was
// walked once per font with no tick (each walk 48 million hops, and 64 of
// them between two clock reads).
func bombSharedDifferences() []byte {
	var fonts, content strings.Builder
	for f := 0; f < 1000; f++ {
		fmt.Fprintf(&fonts, "/F%d << /Subtype /Type1 /Encoding << /Differences 7 0 R >> >> ", f)
		fmt.Fprintf(&content, "/F%d 1 Tf ", f)
	}
	content.WriteString("BT (D) Tj ET")
	extra := []pdfObj{{num: 7, body: "[0 " + strings.Repeat("8 0 R ", 1500000) + "]"}}
	for k := 8; k < 8+40; k++ {
		extra = append(extra, pdfObj{num: k, body: fmt.Sprintf("%d 0 R", k+1)})
	}
	return onePage("<< /Font << "+fonts.String()+">> >>", []byte(content.String()), extra...)
}

// bombXLSXSharedStrings (sweep, class 1): a shared string table of 12
// million empty <si/>: a string header kept apiece.
func bombXLSXSharedStrings(t testing.TB) []byte {
	return buildZip(t,
		zipEntry{"[Content_Types].xml", `<?xml version="1.0"?><Types/>`},
		zipEntry{"xl/workbook.xml", `<?xml version="1.0"?><workbook/>`},
		zipEntry{"xl/sharedStrings.xml", `<?xml version="1.0"?><sst>` + strings.Repeat("<si/>", 12000000) + `</sst>`},
		zipEntry{"xl/worksheets/sheet1.xml", `<?xml version="1.0"?><worksheet><sheetData><row><c t="s"><v>0</v></c></row></sheetData></worksheet>`},
	)
}

// bombEPUBManifest (sweep, class 1): a package document of 2 million
// manifest items and spine references to one chapter.
func bombEPUBManifest(t testing.TB) []byte {
	var items strings.Builder
	for i := 0; i < 1000000; i++ {
		fmt.Fprintf(&items, `<item id="i%d" href="c.xhtml"/><itemref idref="c"/>`, i)
	}
	return buildZip(t,
		zipEntry{"mimetype", "application/epub+zip"},
		zipEntry{"META-INF/container.xml", `<?xml version="1.0"?><container><rootfiles><rootfile full-path="content.opf"/></rootfiles></container>`},
		zipEntry{"c.xhtml", `<html><body><p>chapter</p></body></html>`},
		zipEntry{"content.opf", `<?xml version="1.0"?><package><manifest><item id="c" href="c.xhtml"/>` + items.String() + `</manifest><spine/></package>`},
	)
}

// bombEPUBSpine (sweep, class 1): a spine naming one 30 MB chapter 1000
// times: it was inflated and read once per reference.
func bombEPUBSpine(t testing.TB) []byte {
	return buildZip(t,
		zipEntry{"mimetype", "application/epub+zip"},
		zipEntry{"META-INF/container.xml", `<?xml version="1.0"?><container><rootfiles><rootfile full-path="content.opf"/></rootfiles></container>`},
		zipEntry{"c.xhtml", `<html><body><p>chapter</p>` + strings.Repeat("<b></b>", 30<<20/7) + `</body></html>`},
		zipEntry{"content.opf", `<?xml version="1.0"?><package><manifest><item id="c" href="c.xhtml"/></manifest><spine>` + strings.Repeat(`<itemref idref="c"/>`, 1000) + `</spine></package>`},
	)
}

// bombZipDirectory (sweep, class 1): a zip whose central directory lists
// 600000 entries in 29 MiB: archive/zip built them all (134 MiB) before the
// entry bound was checked.
func bombZipDirectory() []byte {
	var b bytes.Buffer
	lh := make([]byte, 30)
	binary.LittleEndian.PutUint32(lh, 0x04034b50)
	b.Write(lh)
	const n = 600000
	cd := b.Len()
	for i := 0; i < n; i++ {
		ch := make([]byte, 46)
		binary.LittleEndian.PutUint32(ch, 0x02014b50)
		binary.LittleEndian.PutUint16(ch[28:], 5)
		b.Write(ch)
		fmt.Fprintf(&b, "%05x", i)
	}
	e := make([]byte, 22)
	binary.LittleEndian.PutUint32(e, 0x06054b50)
	binary.LittleEndian.PutUint16(e[8:], uint16(n%65536))
	binary.LittleEndian.PutUint16(e[10:], uint16(n%65536))
	binary.LittleEndian.PutUint32(e[12:], uint32(b.Len()-cd))
	binary.LittleEndian.PutUint32(e[16:], uint32(cd))
	b.Write(e)
	return b.Bytes()
}

// bombXMLText (sweep, class 2): a DOCX body of one 60 MB character-data
// token: it was weighed as one unit of work.
func bombXMLText(t testing.TB) []byte {
	return docx(t, `<w:p><w:r><w:t>`+strings.Repeat("x", 60<<20)+`</w:t></w:r></w:p>`)
}

// bombHTMLAttrs (sweep, class 2): HTML tags of 4 MB each, every one a
// token weighed as one unit.
func bombHTMLAttrs() []byte {
	tag := "<p " + strings.Repeat("data-a=x ", (4<<20)/9-1) + ">"
	return []byte(strings.Repeat(tag, 7))
}

// bombRTFRun (sweep, class 2): an RTF body of one 30 MB run of bytes that
// are not UTF-8: decoded whole as Windows-1252 (90 MB) and weighed as one
// unit.
func bombRTFRun() []byte {
	return append([]byte(`{\rtf1 `), append(bytes.Repeat([]byte{0xE9}, 30<<20), '}')...)
}

// bombUTF16Text (sweep, class 1): 32 MB of UTF-16 text: decoded into a
// unit slice, a rune slice and a string (five times the input) before the
// char bound kept 1 MiB of it.
func bombUTF16Text() []byte {
	return append([]byte{0xFF, 0xFE}, bytes.Repeat([]byte{'x', 0}, (32<<20)/2-1)...)
}

// bombFixtures is every adversarial fixture TestBombFixturesUnderCeilings
// runs.
var bombFixtures = []bombFixture{
	{name: "pdf objstm one offset (N1)", format: FormatPDF, build: bombN1},
	{name: "pdf nested trailers (N2)", format: FormatPDF, build: bombN2},
	{name: "pdf inline fonts (N3)", format: FormatPDF, build: bombN3},
	{name: "pdf annotations one dict (N4)", format: FormatPDF, build: bombN4},
	{name: "pdf annotations one string (N4)", format: FormatPDF, build: bombN4Distinct},
	{name: "pdf objstm overlapping offsets", format: FormatPDF, build: bombObjStmOverlap},
	{name: "pdf index re-lex (S-a)", format: FormatPDF, build: bombIndexRelex, deadline: 100 * time.Millisecond},
	{name: "pdf many cmaps (S-b)", format: FormatPDF, build: bombManyCMaps},
	{name: "pdf ascii85 zeros", format: FormatPDF, build: bombA85Zeros},
	{name: "pdf failed filter shared", format: FormatPDF, build: bombFailedFilter, check: func(t *testing.T, res Result) {
		if res.Reason != ReasonFilter || strings.Count(res.Text, "Page") != 2000 {
			t.Errorf("got %s/%s with %d pages read, want every page read and the failed filter noted", res.Status, res.Reason, strings.Count(res.Text, "Page"))
		}
	}},
	{name: "pdf shared content", format: FormatPDF, build: bombSharedContent},
	{name: "pdf shared differences", format: FormatPDF, build: bombSharedDifferences},
	{name: "xlsx shared strings", format: FormatXLSX, build: func() []byte { return bombXLSXSharedStrings(&testing.T{}) }},
	{name: "epub manifest", format: FormatEPUB, build: func() []byte { return bombEPUBManifest(&testing.T{}) }},
	{name: "epub spine", format: FormatEPUB, build: func() []byte { return bombEPUBSpine(&testing.T{}) }, check: func(t *testing.T, res Result) {
		if strings.Count(res.Text, "chapter") != 1 {
			t.Errorf("chapter read %d times, want once", strings.Count(res.Text, "chapter"))
		}
	}},
	{name: "zip directory", format: FormatDOCX, build: bombZipDirectory, heap: 32 << 20},
	{name: "xml text token", format: FormatDOCX, build: func() []byte { return bombXMLText(&testing.T{}) }},
	{name: "html large tags", format: FormatHTML, build: bombHTMLAttrs, deadline: 20 * time.Millisecond},
	{name: "rtf invalid run", format: FormatRTF, build: bombRTFRun, heap: 96 << 20},
	{name: "text utf16", format: FormatText, build: bombUTF16Text},
}

// TestBombFixturesUnderCeilings runs every bomb fixture under the memory
// ceiling and the time bound.
func TestBombFixturesUnderCeilings(t *testing.T) {
	for _, f := range bombFixtures {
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

// TestTicksWeighTheBytesWalked (r4 S-c and sweep, class 2): every reader
// charges the time bound by the bytes it walked, not one unit per token,
// so a token of megabytes is weighed as such. Each row walks about 3 MiB
// in a handful of tokens and must have charged at least that many units.
func TestTicksWeighTheBytesWalked(t *testing.T) {
	const size = 3 << 20 // under the HTML tokenizer's 4 MiB token bound
	big := strings.Repeat("x", size)
	rows := []struct {
		name string
		run  func(o *out)
	}{
		{"xml character data", func(o *out) {
			_ = walkXML([]byte("<a>"+big+"</a>"), o, xmlHandler{})
		}},
		{"html tag", func(o *out) { _ = extractHTML([]byte("<p data-a=\""+big+"\">t</p>"), o) }},
		{"rtf text run", func(o *out) { _ = extractRTF([]byte(`{\rtf1 `+big+`}`), o) }},
		{"cmap token", func(o *out) {
			parseToUnicode([]byte("("+big+") begincodespacerange"), o.meter, new(maxDocCMapBytes))
		}},
		{"pdf index error", func(o *out) {
			_ = extractPDF([]byte("%PDF-1.7\n1 0 obj << /A ("+big+") <zz>"), o)
		}},
		{"pdf annotation", func(o *out) {
			d := &pdfDoc{o: o, objs: map[int]any{}, annotSeen: map[stringID]bool{}}
			d.annotations(pdfDict{"Annots": pdfArray{pdfDict{"Contents": pdfString(strings.Repeat("\x01", size))}}})
		}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			o := newOut(Limits{MaxChars: 16, Deadline: time.Now().Add(time.Hour)}.withDefaults())
			r.run(o)
			if o.steps < size/workUnit {
				t.Fatalf("charged %d units for %d bytes, want at least %d", o.steps, size, size/workUnit)
			}
		})
	}
}

// TestDeadlineStopIsReportedAsTime (r4 nit): a read the clock stops at any
// point is partial/time with Expired set, never what the parser made of the
// part it reached (a page walk cut short read as malformed/format and was
// cached as an outcome of the bytes); a read the clock never stops is the
// full read.
func TestDeadlineStopIsReportedAsTime(t *testing.T) {
	start := time.Unix(1000, 0)
	// The page count moves which tick reads the clock, so some size puts
	// the stop on the root of the page walk (np 14 did on the r3 base).
	for np := 1; np < 140; np++ {
		var pages []string
		for i := 0; i < np; i++ {
			pages = append(pages, fmt.Sprintf("BT /F1 12 Tf (page %d) Tj ET", i))
		}
		// Leaves with no /Type: a page walk cut short finds no page by
		// type either.
		data := bytes.ReplaceAll(simplePDF("", pages...), []byte("/Type /Page /Parent"), []byte("/Parent"))
		full := Extract(Input{Data: data, Format: FormatPDF}, Limits{})
		if full.Status != StatusRead || full.Expired {
			t.Fatalf("np %d full read: %s/%s expired=%v", np, full.Status, full.Reason, full.Expired)
		}
		for k := 1; k < 20; k++ {
			calls := 0
			clock := func() time.Time {
				calls++
				if calls > k {
					return start.Add(time.Hour)
				}
				return start
			}
			res := Extract(Input{Data: data, Format: FormatPDF}, Limits{Now: clock, Deadline: start.Add(time.Second)})
			switch {
			case res.Expired:
				if res.Status != StatusPartial || res.Reason != ReasonTime {
					t.Fatalf("np %d clock stopped at read %d: %s/%s, want partial/time", np, k, res.Status, res.Reason)
				}
			case res.Status != full.Status || res.Text != full.Text:
				t.Fatalf("np %d clock stopped at read %d: %s/%s not expired, want the full read", np, k, res.Status, res.Reason)
			}
		}
	}
}
