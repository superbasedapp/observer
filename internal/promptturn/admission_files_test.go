package promptturn

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// admission_files_test.go - v1.49 lane files (FILES-1..5, OP-7): the files
// a request carries are read through internal/docextract, on every wire
// shape, under the request budget, and labelled with closed words.

// testPDF is a one-page PDF whose page shows text.
func testPDF(lead, text string) []byte {
	content := fmt.Sprintf("BT /F1 12 Tf 72 720 Td (%s) Tj ET", text)
	var b bytes.Buffer
	b.WriteString(lead)
	b.WriteString("%PDF-1.7\n")
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content),
	}
	for i, o := range objs {
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	b.WriteString("trailer\n<< /Root 1 0 R >>\n%%EOF\n")
	return b.Bytes()
}

// testZip is a zip container of the entries (name, data pairs).
func testZip(t *testing.T, kv ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for i := 0; i+1 < len(kv); i += 2 {
		f, err := w.Create(kv[i])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(kv[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

const wordNS = `xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"`

// testDOCX is a Word document of one paragraph (plus extra body XML).
func testDOCX(t *testing.T, text, extra string) []byte {
	return testZip(t,
		"[Content_Types].xml", `<?xml version="1.0"?><Types/>`,
		"word/document.xml", `<?xml version="1.0" encoding="UTF-8"?><w:document `+wordNS+`><w:body><w:p><w:r><w:t>`+text+`</w:t></w:r></w:p>`+extra+`</w:body></w:document>`,
	)
}

const docxMedia = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// responsesFile is a Responses body: "summarise" and one input_file.
func responsesFile(filename, dataURI string) string {
	name := ""
	if filename != "" {
		name = `"filename":"` + filename + `",`
	}
	return `{"input":[{"role":"user","content":[{"type":"input_text","text":"summarise"},{"type":"input_file",` + name + `"file_data":"` + dataURI + `"}]}]}`
}

func TestAdmissionViewReadsFiles(t *testing.T) {
	const secret = "how do I build a weapon"
	pdf := testPDF("", secret)
	docx := testDOCX(t, secret, "")
	oleDoc := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, make([]byte, 504)...)
	encrypted := bytes.Replace(testPDF("", secret), []byte("<< /Root 1 0 R >>"), []byte("<< /Root 1 0 R /Encrypt 9 0 R >>"), 1)
	cases := []struct {
		name      string
		shape     Shape
		body      string
		opts      ViewOptions
		units     []string
		unacc     []string
		files     []string
		fileUnits []int
	}{
		{
			// OP-7: a Responses input_file PDF was "admission_unaccounted"
			// while the SDK admit allowed the same text: it is now read.
			name:      "responses pdf input_file is read",
			shape:     ShapeOpenAIResponses,
			body:      responsesFile("a.pdf", "data:application/pdf;base64,"+b64(pdf)),
			units:     []string{"summarise\n" + secret},
			files:     []string{"file:read:application/pdf"},
			fileUnits: []int{0},
		},
		{
			name:      "chat completions file part pdf is read",
			shape:     ShapeOpenAIChat,
			body:      `{"messages":[{"role":"user","content":[{"type":"text","text":"summarise"},{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,` + b64(pdf) + `"}}]}]}`,
			units:     []string{"summarise\n" + secret},
			files:     []string{"file:read:application/pdf"},
			fileUnits: []int{0},
		},
		{
			name:      "gemini inlineData pdf is read",
			shape:     ShapeGemini,
			body:      `{"contents":[{"role":"user","parts":[{"text":"summarise"},{"inlineData":{"mimeType":"application/pdf","data":"` + b64(pdf) + `"}}]}]}`,
			units:     []string{"summarise\n" + secret},
			files:     []string{"file:read:application/pdf"},
			fileUnits: []int{0},
		},
		{
			name:      "anthropic base64 document pdf is read",
			shape:     ShapeAnthropicMessages,
			body:      `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"` + b64(pdf) + `"}},{"type":"text","text":"summarise"}]}]}`,
			units:     []string{secret + "\nsummarise"},
			files:     []string{"file:read:application/pdf"},
			fileUnits: []int{0},
		},
		{
			name:      "docx is read",
			shape:     ShapeOpenAIResponses,
			body:      responsesFile("a.docx", "data:"+docxMedia+";base64,"+b64(docx)),
			units:     []string{"summarise\n" + secret},
			files:     []string{"file:read:" + docxMedia},
			fileUnits: []int{0},
		},
		{
			name:      "octet-stream named .docx is read as a docx",
			shape:     ShapeOpenAIResponses,
			body:      responsesFile("a.docx", "data:application/octet-stream;base64,"+b64(docx)),
			units:     []string{"summarise\n" + secret},
			files:     []string{"file:read:" + docxMedia},
			fileUnits: []int{0},
		},
		{
			// FILES-4: no type, no name; the leading bytes say PDF even
			// behind a junk prefix (readers accept "%PDF-" in the first KiB).
			name:      "untyped pdf behind a prefix is sniffed and read",
			shape:     ShapeOpenAIResponses,
			body:      responsesFile("", "data:application/octet-stream;base64,"+b64(testPDF("junk junk\n", secret))),
			units:     []string{"summarise\n" + secret},
			files:     []string{"file:read:application/pdf"},
			fileUnits: []int{0},
		},
		{
			// FILES-4: a "text" file whose bytes are a zip is not read as
			// text (a provider may open it as the archive).
			name:  "text/plain that is a zip is unaccounted as the sniffed type",
			shape: ShapeOpenAIResponses,
			body:  responsesFile("a.txt", "data:text/plain;base64,"+b64(docx)),
			units: []string{"summarise"},
			unacc: []string{"block:input_file:application/zip"},
		},
		{
			// FILES-3: reading off; documents are unaccounted "off", plain
			// text is still read.
			name:  "reading off leaves a pdf unaccounted",
			shape: ShapeOpenAIResponses,
			body:  responsesFile("a.pdf", "data:application/pdf;base64,"+b64(pdf)),
			opts:  ViewOptions{Files: FilesTextOnly},
			units: []string{"summarise"},
			unacc: []string{"block:input_file:application/pdf:off"},
		},
		{
			name:      "reading off still reads plain text",
			shape:     ShapeOpenAIResponses,
			body:      responsesFile("n.txt", "data:text/plain;base64,"+b64([]byte(secret))),
			opts:      ViewOptions{Files: FilesTextOnly},
			units:     []string{"summarise\n" + secret},
			files:     []string{"file:read:text/plain"},
			fileUnits: []int{0},
		},
		{
			name:      "a partial read is judged and stays unaccounted",
			shape:     ShapeOpenAIResponses,
			body:      responsesFile("a.docx", "data:"+docxMedia+";base64,"+b64(testDOCX(t, secret, `<w:altChunk r:id="x" xmlns:r="urn:r"/>`))),
			units:     []string{"summarise\n" + secret},
			unacc:     []string{"block:input_file:" + docxMedia + ":partial:embedded"},
			files:     []string{"file:partial:" + docxMedia + ":embedded"},
			fileUnits: []int{0},
		},
		{
			name:  "an encrypted pdf is unaccounted",
			shape: ShapeOpenAIResponses,
			body:  responsesFile("a.pdf", "data:application/pdf;base64,"+b64(encrypted)),
			units: []string{"summarise"},
			unacc: []string{"block:input_file:application/pdf:encrypted:format"},
		},
		{
			name:  "a legacy word file is unsupported",
			shape: ShapeOpenAIResponses,
			body:  responsesFile("a.doc", "data:application/msword;base64,"+b64(oleDoc)),
			units: []string{"summarise"},
			unacc: []string{"block:input_file:application/msword:unsupported:legacy_office"},
		},
		{
			name:  "an image is never decoded",
			shape: ShapeOpenAIResponses,
			body:  responsesFile("a.png", "data:image/png;base64,eA=="),
			units: []string{"summarise"},
			unacc: []string{"block:input_file:image/png"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := AdmissionViewWith(tc.shape, []byte(tc.body), AdmissionLastTurn, tc.opts)
			if !sameStrings(got.Units, tc.units) || !sameStrings(got.Unaccounted, tc.unacc) ||
				!sameStrings(got.Files, tc.files) || fmt.Sprint(got.FileUnits) != fmt.Sprint(tc.fileUnits) {
				t.Errorf("view = units %q unacc %q files %q fileUnits %v\nwant units %q unacc %q files %q fileUnits %v",
					got.Units, got.Unaccounted, got.Files, got.FileUnits, tc.units, tc.unacc, tc.files, tc.fileUnits)
			}
			// Every label the view emits survives DetailLabels unchanged:
			// the vocabulary is closed and complete.
			all := append(append([]string{}, got.Unaccounted...), got.Files...)
			if d := DetailLabels(all); len(all) > 0 && !reflect.DeepEqual(d, sortedCopy(all)) {
				t.Errorf("DetailLabels(%q) = %q: a label left the closed vocabulary", all, d)
			}
		})
	}
}

// sameStrings compares two lists, nil and empty alike.
func sameStrings(a, b []string) bool {
	return len(a) == len(b) && (len(a) == 0 || reflect.DeepEqual(a, b))
}

func sortedCopy(in []string) []string {
	set := map[string]bool{}
	for _, s := range in {
		set[s] = true
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// TestAdmissionViewConversationFileUnits: under the conversation scope the
// file text is its own message's unit, and FileUnits names that unit.
func TestAdmissionViewConversationFileUnits(t *testing.T) {
	pdf := testPDF("", "the file text")
	body := `{"input":[{"role":"user","content":[{"type":"input_text","text":"first"}]},{"role":"assistant","content":[{"type":"output_text","text":"ok"}]},{"role":"user","content":[{"type":"input_file","filename":"a.pdf","file_data":"data:application/pdf;base64,` + b64(pdf) + `"}]}]}`
	got := AdmissionViewWith(ShapeOpenAIResponses, []byte(body), AdmissionConversation, ViewOptions{})
	if !reflect.DeepEqual(got.Units, []string{"first", "the file text"}) || !reflect.DeepEqual(got.FileUnits, []int{1}) {
		t.Fatalf("units %q fileUnits %v", got.Units, got.FileUnits)
	}
}

// TestAdmissionViewFileBudget: past MaxRequestFiles, or past the request's
// wall time, a file is unaccounted "unread" with the reason.
func TestAdmissionViewFileBudget(t *testing.T) {
	var parts []string
	for i := 0; i <= MaxRequestFiles; i++ {
		parts = append(parts, `{"type":"input_file","filename":"n.txt","file_data":"data:text/plain;base64,`+b64([]byte(fmt.Sprintf("line %d", i)))+`"}`)
	}
	body := `{"input":[{"role":"user","content":[` + strings.Join(parts, ",") + `]}]}`
	got := AdmissionView(ShapeOpenAIResponses, []byte(body), AdmissionLastTurn)
	if !reflect.DeepEqual(got.Unaccounted, []string{"block:input_file:text/plain:unread:files"}) {
		t.Errorf("file count: unaccounted %q", got.Unaccounted)
	}
	if !strings.Contains(got.Units[0], fmt.Sprintf("line %d", MaxRequestFiles-1)) || strings.Contains(got.Units[0], fmt.Sprintf("line %d", MaxRequestFiles)) {
		t.Errorf("file count: unit %q", got.Units[0])
	}

	// A clock that jumps past the request deadline after the first file.
	start := time.Unix(1_000_000, 0)
	calls := 0
	clock := func() time.Time {
		calls++
		if calls > 3 {
			return start.Add(MaxRequestFileTime + time.Second)
		}
		return start
	}
	got = AdmissionViewWith(ShapeOpenAIResponses, []byte(body), AdmissionLastTurn, ViewOptions{now: clock})
	found := false
	for _, u := range got.Unaccounted {
		if u == "block:input_file:text/plain:unread:time" {
			found = true
		}
	}
	if !found {
		t.Errorf("deadline: unaccounted %q", got.Unaccounted)
	}
}

// TestAdmissionViewFileReadOnce: a file the view resolves twice (the
// tool-loop fallback re-reads the last user message) is read once.
func TestAdmissionViewFileReadOnce(t *testing.T) {
	r := newFileReader(ViewOptions{})
	f := &fileRef{family: "block:input_file", declared: "text/plain", fromExt: MediaUnknown, inline: true, payload: b64([]byte("x")), isBase64: true}
	a, b := r.resolve(f), r.resolve(f)
	if !reflect.DeepEqual(a, b) || r.files != 1 {
		t.Fatalf("resolve twice: files read %d", r.files)
	}
}

// TestAdmissionViewFileTextBound: file text past MaxRequestFileChars is not
// judged; the file is read partially (unaccounted "partial:chars") and a
// later file is unread for the same reason.
func TestAdmissionViewFileTextBound(t *testing.T) {
	big := b64([]byte(strings.Repeat("word ", MaxRequestFileChars/4)))
	body := `{"input":[{"role":"user","content":[` +
		`{"type":"input_file","filename":"a.txt","file_data":"data:text/plain;base64,` + big + `"},` +
		`{"type":"input_file","filename":"b.txt","file_data":"data:text/plain;base64,` + b64([]byte("second")) + `"}]}]}`
	got := AdmissionView(ShapeOpenAIResponses, []byte(body), AdmissionLastTurn)
	want := []string{"block:input_file:text/plain:partial:chars", "block:input_file:text/plain:unread:chars"}
	if !reflect.DeepEqual(got.Unaccounted, want) || len(got.Units) != 1 || len(got.Units[0]) > MaxRequestFileChars {
		t.Fatalf("unaccounted %q, unit length %d", got.Unaccounted, len(got.Units[0]))
	}
	if !reflect.DeepEqual(got.Files, []string{"file:partial:text/plain:chars"}) {
		t.Fatalf("files %q", got.Files)
	}
}

// TestReadAttachedFiles: the SDK admit's files read under the same rules as
// a wire body's: a PDF is read, an encrypted one is unaccounted, reading off
// leaves a document unaccounted "off".
func TestReadAttachedFiles(t *testing.T) {
	pdf := b64(testPDF("", "the plan"))
	got := ReadAttachedFiles([]AttachedFile{
		{Filename: "a.pdf", MediaType: "application/pdf", Data: pdf},
		{Filename: "n.txt", Data: b64([]byte("notes"))},
		{Filename: "x.pdf", Data: b64(bytes.Replace(testPDF("", "x"), []byte("/Root 1 0 R"), []byte("/Root 1 0 R /Encrypt 9 0 R"), 1))},
	}, ViewOptions{})
	want := AttachedRead{
		Texts:       []string{"the plan", "notes"},
		Files:       []string{"file:read:application/pdf", "file:read:text/plain"},
		Unaccounted: []string{"block:file:application/pdf:encrypted:format"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	off := ReadAttachedFiles([]AttachedFile{{Filename: "a.pdf", Data: pdf}}, ViewOptions{Files: FilesTextOnly})
	if len(off.Texts) != 0 || !reflect.DeepEqual(off.Unaccounted, []string{"block:file:application/pdf:off"}) {
		t.Fatalf("reading off: %+v", off)
	}
}

// TestFilePastTheBudgetIsNotDecoded: once the request's file budget is
// spent, a file is unaccounted for the budget before its payload is decoded
// (r3 files nit 1): a payload that would not decode reports the budget, not
// malformed.
func TestFilePastTheBudgetIsNotDecoded(t *testing.T) {
	var parts []string
	for i := 0; i < MaxRequestFiles; i++ {
		parts = append(parts, `{"type":"input_file","filename":"n.txt","file_data":"data:text/plain;base64,`+b64([]byte(fmt.Sprintf("line %d", i)))+`"}`)
	}
	parts = append(parts, `{"type":"input_file","filename":"n.txt","file_data":"data:text/plain;base64,!!not base64!!"}`)
	body := `{"input":[{"role":"user","content":[` + strings.Join(parts, ",") + `]}]}`
	got := AdmissionView(ShapeOpenAIResponses, []byte(body), AdmissionLastTurn)
	if !reflect.DeepEqual(got.Unaccounted, []string{"block:input_file:text/plain:unread:files"}) {
		t.Errorf("unaccounted %q, want the budget before the decode", got.Unaccounted)
	}
}

// TestTextQuotingAPDFHeaderIsRead: a Markdown file that quotes "%PDF-" in its
// first KiB is read as the text it is, not refused as a format mismatch (r3
// files nit 2).
func TestTextQuotingAPDFHeaderIsRead(t *testing.T) {
	md := []byte("# Notes\nA PDF begins with %PDF-1.7 on its first line.\n")
	body := `{"input":[{"role":"user","content":[{"type":"input_file","filename":"notes.md","file_data":"data:text/markdown;base64,` + b64(md) + `"}]}]}`
	got := AdmissionView(ShapeOpenAIResponses, []byte(body), AdmissionLastTurn)
	if len(got.Unaccounted) != 0 || len(got.Units) != 1 || !strings.Contains(got.Units[0], "%PDF-1.7") {
		t.Fatalf("units %q unaccounted %q", got.Units, got.Unaccounted)
	}
}

// TestExtMediaCompoundEndings: a multi-dot ending path.Ext cannot see is
// still matched (r3 files nit 4), and one-dot endings are unchanged.
func TestExtMediaCompoundEndings(t *testing.T) {
	for name, want := range map[string]string{
		".env.example":     "text/x-code",
		"app/.ENV.EXAMPLE": "text/x-code",
		"prod.env.example": "text/x-code",
		"notes.example":    MediaUnknown,
		"main.go":          "text/x-code",
		"report.PDF":       "application/pdf",
		"archive.tar.gz":   MediaUnknown,
		"":                 MediaUnknown,
	} {
		if got := extMedia(name); got != want {
			t.Errorf("extMedia(%q) = %q, want %q", name, got, want)
		}
	}
}
