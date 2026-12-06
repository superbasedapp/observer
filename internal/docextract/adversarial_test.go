package docextract

import (
	"bytes"
	"compress/zlib"
	a85 "encoding/ascii85"
	"encoding/hex"
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// adversarial_test.go - the round-5 adversarial generator (LEAD design):
// seeded random documents that compose every structure a bomb has used so
// far, each scaled by random amplification parameters, and a test that
// every one stays under the documented ceilings (bombHeapCeiling of live
// heap, bombWallCeiling of wall time). Where a fixture pins one bug, the
// generator pins the meter: a new amplification of these structures, or a
// combination no review listed, is caught here as long as it is built of
// them. The seeds are fixed, so a failure reproduces; ADV_SEEDS-style
// widening is a loop bound below.

// advMaxInput keeps a generated file under the input bound.
const advMaxInput = DefaultMaxInputBytes - 1<<20

// advPDF is one random PDF. Every structure is optional and scaled at
// random: nested form XObjects (each frame holding operand arrays), one
// array shared by every reference a PDF allows (contents, filters, decode
// parameters, kids, annotations, Differences), an object stream with
// overlapping offsets, a run of trailers, fonts (inline and shared, with
// Differences and ToUnicode CMaps), annotations sharing strings, and
// stacked filter chains with predictors.
func advPDF(r *rand.Rand) []byte {
	var objs []pdfObj
	next := 100
	obj := func(body string, data []byte, zip bool) int {
		next++
		objs = append(objs, pdfObj{num: next, body: body, data: data, zip: zip})
		return next
	}
	pick := func(p float64) bool { return r.Float64() < p }
	budget := advMaxInput
	spend := func(n int) bool {
		if n > budget {
			return false
		}
		budget -= n
		return true
	}

	var xobjs, fonts strings.Builder
	var content bytes.Buffer
	var annots []string
	content.WriteString("BT /F0 12 Tf (start) Tj ET\n")

	// A shared array, referenced from everywhere that takes one.
	shared := 0
	if pick(0.6) {
		n := 1 << (10 + r.Intn(11)) // 1 Ki to 1 Mi elements
		elem := []string{"/AHx ", "0 ", "1 0 R ", "(s) ", "[] ", "<<>> "}[r.Intn(6)]
		if spend(n * len(elem)) {
			shared = obj("["+strings.Repeat(elem, n)+"]", nil, false)
		}
	}

	// Nested form XObjects, each frame holding operand arrays.
	if pick(0.6) {
		depth := 1 + r.Intn(DefaultMaxNesting)
		frame := strings.Repeat("["+strings.Repeat("1 ", 1+r.Intn(255))+"] ", 1+r.Intn(4000))
		if spend(len(frame) / 8 * depth) {
			first := next + 1
			for k := 0; k < depth; k++ {
				inner := ""
				if k+1 < depth {
					inner = fmt.Sprintf("/Resources << /XObject << /X %d 0 R >> >>", first+k+1)
				}
				obj("<< /Type /XObject /Subtype /Form "+inner+" >>", []byte(frame+"/X Do"), true)
			}
			fmt.Fprintf(&xobjs, "/X %d 0 R ", first)
			content.WriteString(frame + "/X Do\n")
		}
	}

	// Fonts: inline ones with their own Differences, shared ones with a
	// ToUnicode CMap, and the shared array as a Differences.
	if pick(0.6) {
		n := 1 + r.Intn(50000)
		cmap := ""
		if pick(0.5) {
			var c strings.Builder
			c.WriteString("1 begincodespacerange <00> <FF> endcodespacerange ")
			k := 1 + r.Intn(maxCMapRanges)
			fmt.Fprintf(&c, "%d beginbfrange ", k)
			for i := 0; i < k; i++ {
				c.WriteString("<00> <FF> <0041> ")
			}
			c.WriteString("endbfrange")
			if spend(c.Len()) {
				cmap = fmt.Sprintf(" /ToUnicode %d 0 R", obj("<< >>", []byte(c.String()), true))
			}
		}
		for i := 0; i < n && spend(80); i++ {
			switch {
			case shared != 0 && pick(0.3):
				fmt.Fprintf(&fonts, "/F%d<</Encoding<</Differences %d 0 R>>>>", i, shared)
			case pick(0.5):
				fmt.Fprintf(&fonts, "/F%d<</Encoding<</Differences[0/a]>>%s>>", i, cmap)
			default:
				fmt.Fprintf(&fonts, "/F%d<</Subtype/Type0/Encoding/Identity-H%s>>", i, cmap)
			}
			fmt.Fprintf(&content, "BT /F%d 1 Tf <00> Tj ET ", i)
		}
	}

	// Stacked filter chains, with a predictor and a shared DecodeParms.
	if pick(0.6) {
		n := 1 + r.Intn(2000)
		data := bytes.Repeat([]byte("BT (filtered) Tj ET "), 1+r.Intn(4096))
		for i := 0; i < n; i++ {
			enc, filters := advEncode(r, data)
			parms := ""
			if shared != 0 && pick(0.3) {
				parms = fmt.Sprintf(" /DecodeParms %d 0 R", shared)
			} else if pick(0.2) {
				parms = fmt.Sprintf(" /DecodeParms << /Predictor %d /Columns %d >>", 10+r.Intn(5), 1+r.Intn(1<<20))
			}
			if !spend(len(enc) + 100) {
				break
			}
			num := obj("<< /Filter ["+filters+"]"+parms+" >>", enc, false)
			fmt.Fprintf(&xobjs, "/S%d %d 0 R ", num, num)
			fmt.Fprintf(&content, "/S%d Do ", num)
		}
	}

	// Annotations sharing one string, one dictionary, or the shared array.
	if pick(0.5) {
		n := 1 + r.Intn(100000)
		text := "(" + strings.Repeat("annot ", 1+r.Intn(1<<18)) + ")"
		spend(len(text))
		str := obj(text, nil, false)
		dict := obj(fmt.Sprintf("<< /Contents %d 0 R >>", str), nil, false)
		for i := 0; i < n && spend(32); i++ {
			switch {
			case pick(0.5):
				annots = append(annots, fmt.Sprintf("%d 0 R", dict))
			default:
				annots = append(annots, fmt.Sprintf("<< /Contents %d 0 R >>", str))
			}
		}
	}

	// An object stream naming many objects at overlapping offsets.
	if pick(0.4) {
		n := 1 + r.Intn(200000)
		var header strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&header, "%d %d ", 5000+i, r.Intn(8))
		}
		body := "<< /A [" + strings.Repeat("0 ", 1+r.Intn(1<<16)) + "] >>"
		if spend(header.Len() / 4) {
			obj(fmt.Sprintf("<< /Type /ObjStm /N %d /First %d >>", n, header.Len()), []byte(header.String()+body), true)
		}
	}

	pageRes := "<< /Font << /F0 << >> " + fonts.String() + " >> /XObject << " + xobjs.String() + " >> >>"
	contents := obj("<< >>", content.Bytes(), true)
	kids := "[3 0 R]"
	if shared != 0 && pick(0.3) {
		kids = fmt.Sprintf("%d 0 R", shared)
	}
	contentsRef := fmt.Sprintf("%d 0 R", contents)
	if shared != 0 && pick(0.3) {
		contentsRef = fmt.Sprintf("[%d 0 R %d 0 R]", contents, shared)
	}
	page := fmt.Sprintf("<< /Type /Page /Parent 2 0 R /Resources %s /Contents %s /Annots [%s] >>", pageRes, contentsRef, strings.Join(annots, " "))
	all := append([]pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids " + kids + " /Count 1 >>"},
		{num: 3, body: page},
	}, objs...)
	out := buildPDF("", all, 1, "")

	// A run of trailers, some nested, in what is left of the input bound.
	if pick(0.5) {
		t := "trailer << /Root 1 0 R /Prev << /Root 1 0 R >> >>\n"
		n := min(1+r.Intn(200000), (advMaxInput-len(out))/len(t))
		if n > 0 {
			out = append(out, strings.Repeat(t, n)...)
		}
	}
	return out
}

// advEncode is data under a random chain of up to maxFilterChain filters
// (outermost first, as /Filter names them), and the chain's names.
func advEncode(r *rand.Rand, data []byte) ([]byte, string) {
	n := 1 + r.Intn(maxFilterChain)
	var names []string
	for i := 0; i < n; i++ {
		switch r.Intn(4) {
		case 0:
			var z bytes.Buffer
			w := zlib.NewWriter(&z)
			_, _ = w.Write(data)
			_ = w.Close()
			data = z.Bytes()
			names = append([]string{"/FlateDecode"}, names...)
		case 1:
			data = append([]byte(hex.EncodeToString(data)), '>')
			names = append([]string{"/ASCIIHexDecode"}, names...)
		case 2:
			buf := make([]byte, a85.MaxEncodedLen(len(data)))
			buf = buf[:a85.Encode(buf, data)]
			buf = append(buf, '~', '>')
			data = buf
			names = append([]string{"/ASCII85Decode"}, names...)
		default:
			// RunLength: one repeated-byte run per input byte (the
			// decoder's largest expansion, 128 bytes per 2).
			var rl []byte
			for _, c := range data[:min(len(data), 1<<16)] {
				rl = append(rl, 129, c)
			}
			rl = append(rl, 128)
			data = rl
			names = append([]string{"/RunLengthDecode"}, names...)
		}
		if len(data) > 1<<22 {
			break
		}
	}
	return data, strings.Join(names, " ")
}

// advZip is one random zip-carried document: deep element nesting, many
// parts, a large shared string table, a deep EPUB chapter, and an
// embedded zip (never read, noted).
func advZip(t testing.TB, r *rand.Rand) ([]byte, Format) {
	depth := 1 + r.Intn(DefaultMaxXMLDepth-2)
	deep := strings.Repeat("<w:r>", depth) + "<w:t>deep</w:t>" + strings.Repeat("</w:r>", depth)
	body := strings.Repeat(wPara(strings.Repeat("x", 1+r.Intn(1024)))+deep, 1+r.Intn(2000))
	switch r.Intn(3) {
	case 0:
		var extra []zipEntry
		for i := 0; i < r.Intn(DefaultMaxEntries/2); i++ {
			extra = append(extra, zipEntry{name: fmt.Sprintf("word/header%d.xml", i), data: `<w:hdr xmlns:w="w">` + wPara("h") + `</w:hdr>`})
		}
		extra = append(extra, zipEntry{name: "word/embeddings/inner.zip", data: string(buildZip(t, zipEntry{name: "a.xml", data: body}))})
		return docx(t, body, extra...), FormatDOCX
	case 1:
		n := 1 + r.Intn(maxSharedStrings)
		ss := `<sst>` + strings.Repeat("<si><t>s</t></si>", n) + `</sst>`
		sheet := `<worksheet><sheetData>` + strings.Repeat(`<row><c t="s"><v>0</v></c></row>`, 1+r.Intn(100000)) + `</sheetData></worksheet>`
		return buildZip(t,
			zipEntry{name: "[Content_Types].xml", data: "<Types/>"},
			zipEntry{name: "xl/workbook.xml", data: "<workbook/>"},
			zipEntry{name: "xl/sharedStrings.xml", data: ss},
			zipEntry{name: "xl/worksheets/sheet1.xml", data: sheet},
		), FormatXLSX
	default:
		hdepth := 1 + r.Intn(DefaultMaxXMLDepth-2)
		chapter := "<html><body>" + strings.Repeat("<script>", hdepth) + "x" + strings.Repeat("</script>", hdepth) +
			strings.Repeat(`<p data-a="`+strings.Repeat("a", 1+r.Intn(1<<16))+`">t</p>`, 1+r.Intn(200)) + "</body></html>"
		// One chapter the spine names many times, and many manifest
		// items naming it.
		refs := strings.Repeat(`<itemref idref="c1"/>`, 1+r.Intn(DefaultMaxParts))
		items := `<item id="c1" href="c1.xhtml"/>` + strings.Repeat(`<item id="x" href="c1.xhtml"/>`, r.Intn(DefaultMaxEntries))
		return buildZip(t,
			zipEntry{name: "mimetype", data: "application/epub+zip"},
			zipEntry{name: "META-INF/container.xml", data: `<container><rootfiles><rootfile full-path="OEBPS/content.opf"/></rootfiles></container>`},
			zipEntry{name: "OEBPS/c1.xhtml", data: chapter},
			zipEntry{name: "OEBPS/content.opf", data: `<package><manifest>` + items + `</manifest><spine>` + refs + `</spine></package>`},
		), FormatEPUB
	}
}

// advRTF is one random RTF: groups opened and closed to the bound, \u
// runs, skipped destinations, and long text runs.
func advRTF(r *rand.Rand) []byte {
	var b strings.Builder
	b.WriteString(`{\rtf1 `)
	depth := 1 + r.Intn(DefaultMaxNesting*4-2)
	for i := 0; i < 1+r.Intn(20000) && b.Len() < advMaxInput/2; i++ {
		b.WriteString(strings.Repeat("{", depth))
		switch r.Intn(4) {
		case 0:
			b.WriteString(`荤? `)
		case 1:
			b.WriteString(`\*\fonttbl x`)
		case 2:
			b.WriteString(strings.Repeat("\x80", 1+r.Intn(4096)))
		default:
			b.WriteString(`\par text`)
		}
		b.WriteString(strings.Repeat("}", depth))
	}
	b.WriteString("}")
	return []byte(b.String())
}

// advHTML is one random HTML: raw-element depth to the bound, large
// attribute values, many tokens and comments.
func advHTML(r *rand.Rand) []byte {
	var b strings.Builder
	depth := 1 + r.Intn(DefaultMaxXMLDepth-1)
	b.WriteString(strings.Repeat("<svg>", depth))
	for i := 0; i < 1+r.Intn(200000) && b.Len() < advMaxInput; i++ {
		switch r.Intn(3) {
		case 0:
			fmt.Fprintf(&b, `<p data-x="%s">t</p>`, strings.Repeat("v", 1+r.Intn(1<<14)))
		case 1:
			b.WriteString("<!--" + strings.Repeat("c", 1+r.Intn(4096)) + "-->")
		default:
			b.WriteString("<td>cell</td>")
		}
	}
	b.WriteString(strings.Repeat("</svg>", depth))
	return []byte(b.String())
}

// TestAdversarialGeneratorUnderCeilings builds seeded random documents of
// every format the meter covers and reads each under the documented
// ceilings: at most bombHeapCeiling of live heap and bombWallCeiling of
// wall time, whatever the composition.
func TestAdversarialGeneratorUnderCeilings(t *testing.T) {
	seeds := 6
	if testing.Short() {
		seeds = 2
	}
	gens := []struct {
		name  string
		build func(r *rand.Rand) ([]byte, Format)
	}{
		{"pdf", func(r *rand.Rand) ([]byte, Format) {
			// A composition over the input bound is drawn again (the
			// generator's own size estimate is rough).
			for {
				if b := advPDF(r); len(b) <= DefaultMaxInputBytes {
					return b, FormatPDF
				}
			}
		}},
		{"zip", func(r *rand.Rand) ([]byte, Format) { return advZip(t, r) }},
		{"rtf", func(r *rand.Rand) ([]byte, Format) { return advRTF(r), FormatRTF }},
		{"html", func(r *rand.Rand) ([]byte, Format) { return advHTML(r), FormatHTML }},
	}
	for _, g := range gens {
		n := seeds
		if g.name == "pdf" {
			n = 2 * seeds
		}
		for seed := int64(1); seed <= int64(n); seed++ {
			t.Run(fmt.Sprintf("%s/seed%d", g.name, seed), func(t *testing.T) {
				data, format := g.build(rand.New(rand.NewSource(seed)))
				if len(data) > DefaultMaxInputBytes {
					t.Fatalf("generated %d MiB, over the input bound", len(data)>>20)
				}
				t.Logf("%d KiB", len(data)>>10)
				runBombWithin(t, format, data, 0, bombHeapCeiling)
			})
		}
	}
}
