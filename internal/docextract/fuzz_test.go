package docextract

import (
	"strings"
	"testing"
	"time"
)

// fuzz_test.go - one fuzz target per parser. Each calls extract (no
// recover), so a parser panic fails the target, and checks the result's
// invariants: a status and reason from the closed vocabularies, text within
// the char bound, text only on a read or partial status.

func fuzzLimits() Limits {
	return Limits{
		MaxInputBytes: 1 << 20, MaxDecompressedBytes: 4 << 20, MaxEntries: 64, MaxParts: 16, MaxPages: 16,
		MaxObjects: 4096, MaxNesting: 32, MaxXMLDepth: 64, MaxChars: 64 << 10,
		Deadline: time.Now().Add(2 * time.Second),
	}
}

func checkResult(t *testing.T, r Result, lim Limits) {
	t.Helper()
	okStatus := false
	for _, s := range Statuses {
		okStatus = okStatus || r.Status == s
	}
	if !okStatus {
		t.Fatalf("status %q outside the vocabulary", r.Status)
	}
	if r.Reason != "" {
		okReason := false
		for _, s := range Reasons {
			okReason = okReason || r.Reason == s
		}
		if !okReason {
			t.Fatalf("reason %q outside the vocabulary", r.Reason)
		}
	}
	if len(r.Text) > lim.MaxChars {
		t.Fatalf("text %d bytes over the %d bound", len(r.Text), lim.MaxChars)
	}
	if r.Text != "" && r.Status != StatusRead && r.Status != StatusPartial {
		t.Fatalf("text on status %s", r.Status)
	}
	if r.Status == StatusRead && r.Reason != "" {
		t.Fatalf("read with reason %q", r.Reason)
	}
}

func fuzzFormat(f *testing.F, format Format, seeds ...[]byte) {
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		lim := fuzzLimits()
		checkResult(t, extract(Input{Data: data, Format: format}, lim), lim)
	})
}

func FuzzExtractPDF(f *testing.F) {
	fuzzFormat(f, FormatPDF, simplePDF("", "BT /F1 12 Tf (Hello) Tj ET", "BT [(a) -300 (b)] TJ ET"), cidPDF(true), cidPDF(false),
		formPDF(), objStmPDF(), imagePDF(), diffPDF(), []byte("%PDF-1.4\n1 0 obj [[[[ endobj"))
}

func FuzzExtractZip(f *testing.F) {
	t := &testing.T{}
	fuzzFormat(f, FormatZip,
		docx(t, wPara("Hello")),
		buildZip(t, zipEntry{"xl/workbook.xml", "<w/>"}, zipEntry{"xl/sharedStrings.xml", "<sst><si><t>a</t></si></sst>"},
			zipEntry{"xl/worksheets/sheet1.xml", `<x><row><c t="s"><v>0</v></c></row></x>`}),
		buildZip(t, zipEntry{"ppt/presentation.xml", "<p/>"}, zipEntry{"ppt/slides/slide1.xml", "<s><t>x</t></s>"}),
		odf(t, "application/vnd.oasis.opendocument.text", "<text:p>x</text:p>"),
		epub(t, map[string]string{"c1": "<p>x</p>"}, []string{"c1"}))
}

func FuzzExtractRTF(f *testing.F) {
	fuzzFormat(f, FormatRTF, []byte(`{\rtf1\ansi{\fonttbl{\f0 A;}}Hello\par \'e9荤?{\object x}}`), []byte(`{\rtf1{{{`))
}

func FuzzExtractHTML(f *testing.F) {
	fuzzFormat(f, FormatHTML, []byte(`<html><head><title>t</title><script>x</script></head><body><p>a&amp;b</p><!--c--><img alt=d></body></html>`),
		[]byte("<p"+strings.Repeat("<b>", 100)))
}

func FuzzExtractText(f *testing.F) {
	fuzzFormat(f, FormatText, []byte("hello"), []byte("\xFF\xFEh\x00"), []byte("\xEF\xBB\xBFx"))
}

func FuzzXML(f *testing.F) {
	f.Add([]byte(billionLaughs))
	f.Add([]byte(`<a><b>text</b></a>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		lim := fuzzLimits().withDefaults()
		o := newOut(lim)
		c := &textCollector{o: o, textElems: set("b"), blockElems: set("a")}
		_ = walkXML(data, o, c.handler())
		if o.b.Len() > lim.MaxChars {
			t.Fatalf("text over the bound")
		}
	})
}

func FuzzSniff(f *testing.F) {
	f.Add([]byte("%PDF-1.7"))
	f.Add([]byte("PK\x03\x04"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = Sniff(data)
	})
}
