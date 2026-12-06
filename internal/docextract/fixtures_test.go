package docextract

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"strings"
	"testing"
)

// fixtures_test.go - small builders for the test documents: hand-built PDFs
// and zip containers, so every fixture is visible in the test that uses it.

// pdfObj is one indirect object's body.
type pdfObj struct {
	num  int
	body string // a value, or a dictionary for a stream
	data []byte // stream data (nil: not a stream)
	zip  bool   // FlateDecode the stream data
}

// buildPDF writes a PDF: header (after lead), the objects, a trailer naming
// root (and extra trailer entries).
func buildPDF(lead string, objs []pdfObj, root int, trailerExtra string) []byte {
	var b bytes.Buffer
	b.WriteString(lead)
	b.WriteString("%PDF-1.7\n%\xE2\xE3\xCF\xD3\n")
	for _, o := range objs {
		fmt.Fprintf(&b, "%d 0 obj\n", o.num)
		if o.data == nil {
			b.WriteString(o.body)
		} else {
			data := o.data
			dict := strings.TrimSuffix(strings.TrimSpace(o.body), ">>")
			if o.zip {
				var z bytes.Buffer
				w := zlib.NewWriter(&z)
				_, _ = w.Write(data)
				_ = w.Close()
				data = z.Bytes()
				dict += " /Filter /FlateDecode"
			}
			fmt.Fprintf(&b, "%s /Length %d >>\nstream\n", dict, len(data))
			b.Write(data)
			b.WriteString("\nendstream")
		}
		b.WriteString("\nendobj\n")
	}
	fmt.Fprintf(&b, "trailer\n<< /Root %d 0 R %s >>\n%%%%EOF\n", root, trailerExtra)
	return b.Bytes()
}

// simplePDF is a one-font PDF with one page per content stream.
func simplePDF(lead string, pages ...string) []byte {
	objs := []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 3, body: "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"},
	}
	var kids []string
	for i, content := range pages {
		pn, cn := 10+2*i, 11+2*i
		kids = append(kids, fmt.Sprintf("%d 0 R", pn))
		objs = append(objs,
			pdfObj{num: pn, body: fmt.Sprintf("<< /Type /Page /Parent 2 0 R /Contents %d 0 R >>", cn)},
			pdfObj{num: cn, body: "<< >>", data: []byte(content), zip: i%2 == 1},
		)
	}
	objs = append(objs, pdfObj{num: 2, body: fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d /Resources << /Font << /F1 3 0 R >> >> >>", strings.Join(kids, " "), len(pages))})
	return buildPDF(lead, objs, 1, "")
}

// zipEntry is one container entry.
type zipEntry struct {
	name string
	data string
}

// buildZip writes a zip container (entries in order, deflated).
func buildZip(t testing.TB, entries ...zipEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, e := range entries {
		f, err := w.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(e.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

const (
	wNS = `xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"`
	aNS = `xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"`
)

func docx(t testing.TB, body string, extra ...zipEntry) []byte {
	entries := []zipEntry{
		{"[Content_Types].xml", `<?xml version="1.0"?><Types/>`},
		{"word/document.xml", `<?xml version="1.0" encoding="UTF-8"?><w:document ` + wNS + `><w:body>` + body + `</w:body></w:document>`},
	}
	return buildZip(t, append(entries, extra...)...)
}

func wPara(text string) string { return `<w:p><w:r><w:t>` + text + `</w:t></w:r></w:p>` }

func odf(t testing.TB, mime, content string, extra ...zipEntry) []byte {
	entries := []zipEntry{
		{"mimetype", mime},
		{"META-INF/manifest.xml", `<?xml version="1.0"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"/>`},
		{"content.xml", `<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"><office:body>` + content + `</office:body></office:document-content>`},
	}
	return buildZip(t, append(entries, extra...)...)
}

func epub(t testing.TB, chapters map[string]string, spine []string, extra ...zipEntry) []byte {
	var items, refs strings.Builder
	entries := []zipEntry{
		{"mimetype", "application/epub+zip"},
		{"META-INF/container.xml", `<?xml version="1.0"?><container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles></container>`},
	}
	for _, id := range spine {
		fmt.Fprintf(&items, `<item id="%s" href="%s.xhtml" media-type="application/xhtml+xml"/>`, id, id)
		fmt.Fprintf(&refs, `<itemref idref="%s"/>`, id)
		entries = append(entries, zipEntry{"OEBPS/" + id + ".xhtml", `<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>t</title></head><body>` + chapters[id] + `</body></html>`})
	}
	entries = append(entries, zipEntry{"OEBPS/content.opf", `<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf"><manifest>` + items.String() + `</manifest><spine>` + refs.String() + `</spine></package>`})
	return buildZip(t, append(entries, extra...)...)
}

func newZipWriter(w io.Writer) *zip.Writer { return zip.NewWriter(w) }

func zipHeader(name string) *zip.FileHeader { return &zip.FileHeader{Name: name, Method: zip.Deflate} }
