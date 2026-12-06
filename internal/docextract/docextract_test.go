package docextract

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestExtract is the format table: each row a file, the status and reason
// it must yield, and text it must (and must not) contain.
func TestExtract(t *testing.T) {
	big := strings.Repeat("word ", 100)
	rows := []struct {
		name    string
		format  Format
		data    []byte
		lim     Limits
		status  Status
		reason  string
		want    []string
		notWant []string
	}{
		// plain text kinds
		{name: "text", format: FormatText, data: []byte("hello world"), status: StatusRead, want: []string{"hello world"}},
		{name: "text utf8 bom", format: FormatText, data: []byte("\xEF\xBB\xBFhi"), status: StatusRead, want: []string{"hi"}, notWant: []string{"\uFEFF"}},
		{name: "text utf16le bom", format: FormatText, data: []byte("\xFF\xFEh\x00i\x00"), status: StatusRead, want: []string{"hi"}},
		{name: "text invalid utf8", format: FormatText, data: []byte("caf\xE9"), status: StatusMalformed, reason: ReasonNotText},
		{name: "text with NUL", format: FormatText, data: []byte("a\x00b"), status: StatusMalformed, reason: ReasonNotText},
		{name: "text over the char bound", format: FormatText, data: []byte(big), lim: Limits{MaxChars: 20}, status: StatusPartial, reason: ReasonChars, want: []string{"word word"}},
		{name: "text over the input bound", format: FormatText, data: []byte(big), lim: Limits{MaxInputBytes: 10}, status: StatusTooLarge, reason: ReasonInput},

		// HTML
		{
			name: "html", format: FormatHTML, data: []byte(`<html><head><title>T1</title><style>.x{}</style><script>evil()</script></head><body><p>Hello &amp; welcome</p><!-- hidden note --><img alt="a cat"><td>c1</td></body></html>`),
			// Script and style bodies are read too (r3 files S3): a model
			// reading the markup sees them.
			status: StatusRead, want: []string{"T1", "Hello & welcome", "hidden note", "a cat", "c1", "evil()", ".x{}"},
		},

		// RTF
		{
			name: "rtf", format: FormatRTF, data: []byte(`{\rtf1\ansi{\fonttbl{\f0 Arial;}}{\*\generator Gen;}Hello\par Caf\'e9 \u8364?{\info{\title T}}x}`),
			status: StatusRead, want: []string{"Hello\n", "Caf\u00e9", "\u20AC", "x"}, notWant: []string{"Arial", "Gen", "?"},
		},
		{name: "rtf object", format: FormatRTF, data: []byte(`{\rtf1 text{\object\objemb{\*\objdata 0102}}}`), status: StatusPartial, reason: ReasonEmbedded, want: []string{"text"}},
		{name: "rtf deep nesting", format: FormatRTF, data: []byte(`{\rtf1` + strings.Repeat("{", 10000) + `}`), status: StatusMalformed, reason: ReasonDepth},
		{name: "rtf not rtf", format: FormatRTF, data: []byte(`hello`), status: StatusMalformed, reason: ReasonFormat},

		// PDF
		{name: "pdf", format: FormatPDF, data: simplePDF("", "BT /F1 12 Tf 72 720 Td (Hello PDF) Tj ET"), status: StatusRead, want: []string{"Hello PDF"}},
		{
			name: "pdf flate and TJ", format: FormatPDF, data: simplePDF("", "BT /F1 12 Tf (One) Tj ET", "BT /F1 12 Tf [(Tw) 20 (o) -500 (words)] TJ T* (next) Tj ET"),
			status: StatusRead, want: []string{"One", "Two words", "next"},
		},
		{name: "pdf leading bytes", format: FormatPDF, data: simplePDF(strings.Repeat("junk ", 50), "BT /F1 1 Tf (Lead) Tj ET"), status: StatusRead, want: []string{"Lead"}},
		{name: "pdf not a pdf", format: FormatPDF, data: []byte("just text"), status: StatusMalformed, reason: ReasonFormat},
		{name: "pdf encrypted", format: FormatPDF, data: buildPDF("", []pdfObj{{num: 1, body: "<< /Type /Catalog >>"}, {num: 9, body: "<< /Filter /Standard >>"}}, 1, "/Encrypt 9 0 R"), status: StatusEncrypted},
		{
			name: "pdf over the page bound", format: FormatPDF, data: simplePDF("", "BT /F1 1 Tf (p1) Tj ET", "BT /F1 1 Tf (p2) Tj ET", "BT /F1 1 Tf (p3) Tj ET"), lim: Limits{MaxPages: 2},
			status: StatusPartial, reason: ReasonPages, want: []string{"p1", "p2"}, notWant: []string{"p3"},
		},
		{name: "pdf image-only page", format: FormatPDF, data: imagePDF(), status: StatusPartial, reason: ReasonImages},
		{name: "pdf identity font without ToUnicode", format: FormatPDF, data: cidPDF(false), status: StatusPartial, reason: ReasonGlyphs},
		{name: "pdf identity font with ToUnicode", format: FormatPDF, data: cidPDF(true), status: StatusRead, want: []string{"AB"}},
		{name: "pdf form xobject and annotation", format: FormatPDF, data: formPDF(), status: StatusRead, want: []string{"in form", "a note"}},
		{name: "pdf object stream", format: FormatPDF, data: objStmPDF(), status: StatusRead, want: []string{"from objstm"}},
		{name: "pdf deep nesting", format: FormatPDF, data: buildPDF("", []pdfObj{{num: 1, body: strings.Repeat("[", 5000)}}, 1, ""), status: StatusMalformed, reason: ReasonDepth},
		{name: "pdf too many objects", format: FormatPDF, data: manyObjectsPDF(50), lim: Limits{MaxObjects: 10}, status: StatusTooLarge, reason: ReasonObjects},
		{name: "pdf flate bomb", format: FormatPDF, data: bombPDF(), lim: Limits{MaxDecompressedBytes: 1 << 20}, status: StatusPartial, reason: ReasonBytes},
		{name: "pdf differences", format: FormatPDF, data: diffPDF(), status: StatusRead, want: []string{"\uFB01\u20AC"}},

		// DOCX
		{
			name: "docx", format: FormatDOCX, data: docx(t, wPara("Hello")+wPara("World"), zipEntry{"word/header1.xml", `<w:hdr ` + wNS + `>` + wPara("Head") + `</w:hdr>`}),
			status: StatusRead, want: []string{"Hello\nWorld", "Head"},
		},
		{name: "docx as any zip", format: FormatZip, data: docx(t, wPara("Zipped")), status: StatusRead, want: []string{"Zipped"}},
		{name: "docx altChunk", format: FormatDOCX, data: docx(t, wPara("A")+`<w:altChunk/>`), status: StatusPartial, reason: ReasonEmbedded, want: []string{"A"}},
		{name: "docx billion laughs", format: FormatDOCX, data: buildZip(t, zipEntry{"word/document.xml", billionLaughs}), status: StatusMalformed, reason: ReasonEntity},
		{name: "docx external entity", format: FormatDOCX, data: buildZip(t, zipEntry{"word/document.xml", `<?xml version="1.0"?><!DOCTYPE d [<!ENTITY x SYSTEM "file:///etc/passwd">]><d>&x;</d>`}), status: StatusMalformed, reason: ReasonEntity},
		{name: "docx deep xml", format: FormatDOCX, data: buildZip(t, zipEntry{"word/document.xml", strings.Repeat("<a>", 300) + strings.Repeat("</a>", 300)}), status: StatusMalformed, reason: ReasonDepth},
		{name: "docx declared, xlsx inside", format: FormatDOCX, data: buildZip(t, zipEntry{"xl/workbook.xml", "<w/>"}), status: StatusMalformed, reason: ReasonFormat},
		{name: "zip bomb", format: FormatDOCX, data: docxBomb(t), lim: Limits{MaxDecompressedBytes: 1 << 20}, status: StatusPartial, reason: ReasonBytes},
		{name: "zip too many entries", format: FormatDOCX, data: manyEntries(t, 50), lim: Limits{MaxEntries: 10}, status: StatusTooLarge, reason: ReasonEntries},
		{name: "zip duplicate entry", format: FormatDOCX, data: dupZip(t), status: StatusMalformed, reason: ReasonFormat},
		{name: "plain zip", format: FormatZip, data: buildZip(t, zipEntry{"a.txt", "x"}), status: StatusUnsupported, reason: ReasonArchive},
		{name: "zip prepended text", format: FormatDOCX, data: append([]byte("prefix text\n"), docx(t, wPara("Behind"))...), status: StatusRead, want: []string{"Behind"}},

		// XLSX, PPTX
		{
			name: "xlsx", format: FormatXLSX, data: buildZip(t,
				zipEntry{"xl/workbook.xml", "<workbook/>"},
				zipEntry{"xl/sharedStrings.xml", `<sst><si><t>Name</t></si><si><r><t>Al</t></r><r><t>ice</t></r></si></sst>`},
				zipEntry{"xl/worksheets/sheet1.xml", `<worksheet><sheetData><row><c t="s"><v>0</v></c><c><v>42</v></c></row><row><c t="s"><v>1</v></c><c t="inlineStr"><is><t>inline</t></is></c><c><f>SUM(A1)</f><v>7</v></c></row></sheetData></worksheet>`}),
			status: StatusRead, want: []string{"Name\t42", "Alice\tinline\t7"}, notWant: []string{"SUM"},
		},
		{
			name: "pptx slide order", format: FormatPPTX, data: buildZip(t,
				zipEntry{"ppt/presentation.xml", "<p/>"},
				zipEntry{"ppt/slides/slide10.xml", `<p:sld ` + aNS + `><a:p><a:r><a:t>ten</a:t></a:r></a:p></p:sld>`},
				zipEntry{"ppt/slides/slide2.xml", `<p:sld ` + aNS + `><a:p><a:r><a:t>two</a:t></a:r></a:p></p:sld>`}),
			status: StatusRead, want: []string{"two\n\nten"},
		},
		{
			name: "pptx over the part bound", format: FormatPPTX, data: buildZip(t,
				zipEntry{"ppt/presentation.xml", "<p/>"},
				zipEntry{"ppt/slides/slide1.xml", `<p:sld ` + aNS + `><a:p><a:r><a:t>one</a:t></a:r></a:p></p:sld>`},
				zipEntry{"ppt/slides/slide2.xml", `<p:sld ` + aNS + `><a:p><a:r><a:t>two</a:t></a:r></a:p></p:sld>`}),
			lim: Limits{MaxParts: 1}, status: StatusPartial, reason: ReasonParts, want: []string{"one"}, notWant: []string{"two"},
		},

		// OpenDocument
		{
			name: "odt", format: FormatODT, data: odf(t, "application/vnd.oasis.opendocument.text", `<text:p>Hello<text:s text:c="2"/>there<text:tab/>tab</text:p><text:h>Title</text:h>`),
			status: StatusRead, want: []string{"Hello  there\ttab", "Title"},
		},
		{
			name: "ods", format: FormatODS, data: odf(t, "application/vnd.oasis.opendocument.spreadsheet", `<table:table><table:table-row><table:table-cell><text:p>a1</text:p></table:table-cell><table:table-cell><text:p>b1</text:p></table:table-cell></table:table-row></table:table>`),
			status: StatusRead, want: []string{"a1", "b1"},
		},
		{name: "odp", format: FormatODP, data: odf(t, "application/vnd.oasis.opendocument.presentation", `<text:p>slide text</text:p>`), status: StatusRead, want: []string{"slide text"}},
		{name: "odt encrypted", format: FormatODT, data: buildZip(t,
			zipEntry{"mimetype", "application/vnd.oasis.opendocument.text"},
			zipEntry{"META-INF/manifest.xml", `<manifest><file-entry><encryption-data/></file-entry></manifest>`},
			zipEntry{"content.xml", "<x/>"}), status: StatusEncrypted},

		// EPUB
		{
			name: "epub", format: FormatEPUB, data: epub(t, map[string]string{"c2": "<p>second</p>", "c1": "<p>first</p>"}, []string{"c1", "c2"}),
			status: StatusRead, want: []string{"first", "second"},
		},
		{
			name: "epub drm", format: FormatEPUB, data: epub(t, map[string]string{"c1": "<p>x</p>"}, []string{"c1"},
				zipEntry{"META-INF/encryption.xml", `<encryption><EncryptedData><EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/><CipherData><CipherReference URI="OEBPS/c1.xhtml"/></CipherData></EncryptedData></encryption>`}),
			status: StatusEncrypted,
		},

		// legacy and others
		{name: "legacy office", format: FormatOLE, data: []byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1rest"), status: StatusUnsupported, reason: ReasonLegacyOffice},
		{name: "encrypted ooxml", format: FormatDOCX, data: append([]byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"), utf16le("EncryptionInfo")...), status: StatusMalformed, reason: ReasonFormat},
		{name: "encrypted ooxml as ole", format: FormatOLE, data: append([]byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"), utf16le("EncryptionInfo")...), status: StatusEncrypted},
		{name: "image", format: FormatImage, data: []byte("\x89PNG\r\n\x1a\n"), status: StatusUnsupported},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got := Extract(Input{Data: r.data, Format: r.format}, r.lim)
			if got.Status != r.status || (r.reason != "" && got.Reason != r.reason) {
				t.Fatalf("status %s/%s, want %s/%s (text %q)", got.Status, got.Reason, r.status, r.reason, got.Text)
			}
			for _, w := range r.want {
				if !strings.Contains(got.Text, w) {
					t.Errorf("text %q does not contain %q", got.Text, w)
				}
			}
			for _, w := range r.notWant {
				if strings.Contains(got.Text, w) {
					t.Errorf("text %q contains %q", got.Text, w)
				}
			}
		})
	}
}

// TestExtractTimeBound: a clock past the deadline stops the read as partial
// (time), never as a full read.
func TestExtractTimeBound(t *testing.T) {
	start := time.Unix(1000, 0)
	calls := 0
	now := func() time.Time {
		calls++
		return start.Add(time.Duration(calls) * time.Second)
	}
	var pages []string
	for i := 0; i < 50; i++ {
		pages = append(pages, strings.Repeat("BT /F1 1 Tf (x) Tj ET\n", 100))
	}
	got := Extract(Input{Data: simplePDF("", pages...), Format: FormatPDF}, Limits{Now: now, Deadline: start.Add(3 * time.Second)})
	if got.Status != StatusPartial || got.Reason != ReasonTime {
		t.Fatalf("got %s/%s, want partial/time", got.Status, got.Reason)
	}
}

// TestSniff is the signature table (FILES-4: the first KiB).
func TestSniff(t *testing.T) {
	rows := []struct {
		name string
		data []byte
		want Format
	}{
		{"pdf", []byte("%PDF-1.7\n"), FormatPDF},
		{"pdf after leading bytes", append(bytes.Repeat([]byte("x"), 900), "%PDF-1.4"...), FormatPDF},
		{"pdf past the window", append(bytes.Repeat([]byte("x"), 1100), "%PDF-1.4"...), FormatUnknown},
		{"zip", []byte("PK\x03\x04rest"), FormatZip},
		{"zip prepended text", append([]byte("#!/bin/sh\nexit\n"), "PK\x03\x04"...), FormatZip},
		{"empty zip", []byte("PK\x05\x06"), FormatZip},
		{"rtf", []byte(`{\rtf1 x}`), FormatRTF},
		{"rtf after bom", []byte("\xEF\xBB\xBF{\\rtf1 x}"), FormatRTF},
		{"ole", []byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"), FormatOLE},
		{"png", []byte("\x89PNG\r\n\x1a\nxx"), FormatImage},
		{"jpeg", []byte("\xFF\xD8\xFF\xE0"), FormatImage},
		{"webp", []byte("RIFF\x00\x00\x00\x00WEBPVP8 "), FormatImage},
		{"text", []byte("PKI notes: rotate keys"), FormatUnknown},
		{"rtf not at the start", []byte(`note: {\rtf1`), FormatUnknown},
	}
	for _, r := range rows {
		if got := Sniff(r.data); got != r.want {
			t.Errorf("%s: Sniff = %q, want %q", r.name, got, r.want)
		}
	}
}

// TestSniffFor: a file declared as a text kind names another format only by
// a signature at its start (r3 files nit 2); any other declared kind keeps
// the whole window.
func TestSniffFor(t *testing.T) {
	quoted := []byte("# PDF notes\nA PDF starts with %PDF-1.7 and a zip with PK\x03\x04.\n")
	rows := []struct {
		name     string
		data     []byte
		declared Format
		want     Format
	}{
		{"markdown quoting a pdf header", quoted, FormatText, FormatUnknown},
		{"html quoting a zip header", append([]byte("<p>magic: "), "PK\x03\x04</p>"...), FormatHTML, FormatUnknown},
		{"text that is a pdf", []byte("%PDF-1.7\n"), FormatText, FormatPDF},
		{"text that is a zip after a bom", []byte("\xEF\xBB\xBFPK\x03\x04"), FormatText, FormatZip},
		{"text that is an image", []byte("\x89PNG\r\n\x1a\nxx"), FormatText, FormatImage},
		{"pdf with leading bytes", append(bytes.Repeat([]byte("x"), 900), "%PDF-1.4"...), FormatPDF, FormatPDF},
		{"docx prepended", append([]byte("junk"), "PK\x03\x04"...), FormatDOCX, FormatZip},
		{"undeclared keeps the window", quoted, FormatUnknown, FormatPDF},
	}
	for _, r := range rows {
		if got := SniffFor(r.data, r.declared); got != r.want {
			t.Errorf("%s: SniffFor = %q, want %q", r.name, got, r.want)
		}
	}
}

// TestCompatible is the declared-versus-signature table.
func TestCompatible(t *testing.T) {
	rows := []struct {
		declared, sniffed Format
		want              bool
	}{
		{FormatPDF, FormatPDF, true},
		{FormatDOCX, FormatZip, true},
		{FormatEPUB, FormatZip, true},
		{FormatDOCX, FormatOLE, true},
		{FormatOLE, FormatOLE, true},
		{FormatText, FormatPDF, false},
		{FormatPDF, FormatZip, false},
		{FormatText, FormatZip, false},
		{FormatHTML, FormatRTF, false},
		{FormatODT, FormatOLE, false},
	}
	for _, r := range rows {
		if got := Compatible(r.declared, r.sniffed); got != r.want {
			t.Errorf("Compatible(%s, %s) = %v, want %v", r.declared, r.sniffed, got, r.want)
		}
	}
}

// TestEveryMediaTypeHasAFormat pins the media table: every entry names a
// known format.
func TestEveryMediaTypeHasAFormat(t *testing.T) {
	known := map[Format]bool{
		FormatText: true, FormatHTML: true, FormatRTF: true, FormatPDF: true, FormatDOCX: true, FormatXLSX: true,
		FormatPPTX: true, FormatODT: true, FormatODS: true, FormatODP: true, FormatEPUB: true, FormatZip: true, FormatOLE: true,
	}
	for _, m := range MediaTypes() {
		if !known[FormatForMedia(m)] {
			t.Errorf("%s maps to unknown format %q", m, FormatForMedia(m))
		}
	}
}

// --- fixtures ------------------------------------------------------------------

const billionLaughs = `<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
]>
<lolz>&lol3;</lolz>`

func imagePDF() []byte {
	return buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Resources << /XObject << /Im1 5 0 R >> >> /Contents 4 0 R >>"},
		{num: 4, body: "<< >>", data: []byte("q 100 0 0 100 0 0 cm /Im1 Do Q")},
		{num: 5, body: "<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 /ColorSpace /DeviceGray >>", data: []byte{0}},
	}, 1, "")
}

func cidPDF(withMap bool) []byte {
	font := "<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H >>"
	objs := []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"},
		{num: 4, body: "<< >>", data: []byte("BT /F1 12 Tf <00010002> Tj ET")},
	}
	if withMap {
		font = "<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /ToUnicode 6 0 R >>"
		objs = append(objs, pdfObj{num: 6, body: "<< >>", zip: true, data: []byte(
			"/CIDInit /ProcSet findresource begin 12 dict begin begincmap 1 begincodespacerange <0000> <FFFF> endcodespacerange " +
				"1 beginbfchar <0001> <0041> endbfchar 1 beginbfrange <0002> <0003> <0042> endbfrange endcmap end end")})
	}
	return buildPDF("", append(objs, pdfObj{num: 5, body: font}), 1, "")
}

func formPDF() []byte {
	return buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Resources << /XObject << /Fm1 5 0 R >> /Font << /F1 6 0 R >> >> /Contents 4 0 R /Annots [7 0 R] >>"},
		{num: 4, body: "<< >>", data: []byte("/Fm1 Do")},
		{num: 5, body: "<< /Type /XObject /Subtype /Form /BBox [0 0 10 10] >>", data: []byte("BT /F1 9 Tf (in form) Tj ET /Fm1 Do")},
		{num: 6, body: "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"},
		{num: 7, body: "<< /Type /Annot /Subtype /Text /Contents (a note) >>"},
	}, 1, "")
}

func objStmPDF() []byte {
	inner := "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
	header := "6 0 "
	stm := header + inner
	return buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Resources << /Font << /F1 6 0 R >> >> /Contents 4 0 R >>"},
		{num: 4, body: "<< >>", data: []byte("BT /F1 9 Tf (from objstm) Tj ET")},
		{num: 5, body: fmt.Sprintf("<< /Type /ObjStm /N 1 /First %d >>", len(header)), data: []byte(stm), zip: true},
	}, 1, "")
}

func manyObjectsPDF(n int) []byte {
	objs := []pdfObj{{num: 1, body: "<< /Type /Catalog >>"}}
	for i := 0; i < n; i++ {
		objs = append(objs, pdfObj{num: 100 + i, body: "<< /K 1 >>"})
	}
	return buildPDF("", objs, 1, "")
}

func bombPDF() []byte {
	return buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Contents 4 0 R >>"},
		{num: 4, body: "<< >>", data: bytes.Repeat([]byte(" "), 8<<20), zip: true},
	}, 1, "")
}

func diffPDF() []byte {
	return buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"},
		{num: 4, body: "<< >>", data: []byte("BT /F1 9 Tf <0180> Tj ET")},
		{num: 5, body: "<< /Type /Font /Subtype /Type1 /BaseFont /X /Encoding << /BaseEncoding /WinAnsiEncoding /Differences [1 /fi] >> >>"},
	}, 1, "")
}

// docxBomb is a DOCX whose body inflates far past any bound.
func docxBomb(t testing.TB) []byte {
	var b bytes.Buffer
	w := newZipWriter(&b)
	f, err := w.CreateHeader(zipHeader("word/document.xml"))
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte(" "), 1<<20)
	for i := 0; i < 16; i++ {
		_, _ = f.Write(chunk)
	}
	_ = w.Close()
	return b.Bytes()
}

func manyEntries(t testing.TB, n int) []byte {
	var e []zipEntry
	for i := 0; i < n; i++ {
		e = append(e, zipEntry{fmt.Sprintf("f%d", i), "x"})
	}
	return buildZip(t, e...)
}

func dupZip(t testing.TB) []byte {
	return buildZip(t, zipEntry{"word/document.xml", "<a/>"}, zipEntry{"word/document.xml", "<b/>"})
}

// TestExtractPDFReferenceCycles: a page tree whose kids name an ancestor, and
// a reference that names itself, end (the page walk's seen set and the hop
// bound on resolve) and still read the one real page.
func TestExtractPDFReferenceCycles(t *testing.T) {
	data := buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [2 0 R 4 0 R 10 0 R] /Count 1 /Resources 5 0 R >>"},
		{num: 3, body: "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"},
		{num: 4, body: "<< /Type /Pages /Kids [1 0 R 2 0 R 4 0 R] /Count 0 >>"},
		{num: 5, body: "5 0 R"},
		{num: 10, body: "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> /Contents 11 0 R >>"},
		{num: 11, body: "<< >>", data: []byte("BT /F1 1 Tf (Loop) Tj ET")},
	}, 1, "")
	done := make(chan Result, 1)
	go func() { done <- Extract(Input{Data: data, Format: FormatPDF}, Limits{}) }()
	select {
	case res := <-done:
		if !strings.Contains(res.Text, "Loop") {
			t.Fatalf("text %q (status %s %s), want the real page read", res.Text, res.Status, res.Reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Extract did not end on a reference cycle")
	}
}
