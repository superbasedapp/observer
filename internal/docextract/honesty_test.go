package docextract

import (
	"strings"
	"testing"
)

// honesty_test.go - r3 files S3: content a read drops is never reported as
// read. Each row is content the round-2 reader skipped while saying "read":
// it is now read, or the read is partial with the reason.
func TestDroppedContentIsNotRead(t *testing.T) {
	media := strings.Repeat("\x89PNG", 1024)
	rows := []struct {
		name   string
		format Format
		data   []byte
		status Status
		reason string
		want   []string
	}{
		{
			name: "html raw elements and attributes", format: FormatHTML,
			data: []byte(`<html><head><meta name="description" content="meta words"></head><body><p data-x="data words">p</p>` +
				`<iframe srcdoc="&lt;p&gt;frame words&lt;/p&gt;"></iframe><svg><text>svg words</text></svg><template>tpl words</template>` +
				`<object><p>fallback words</p></object><a href="https://x.test/y" class="c">link</a></body></html>`),
			status: StatusRead,
			want:   []string{"meta words", "data words", "frame words", "svg words", "tpl words", "fallback words", "link"},
		},
		{
			name: "rtf header, footer and comment", format: FormatRTF,
			data:   []byte(`{\rtf1{\header Head words}{\footer Foot words}Body{\*\atnid x}{\*\annotation Comment words}}`),
			status: StatusRead, want: []string{"Head words", "Foot words", "Body", "Comment words"},
		},
		{
			name: "rtf picture", format: FormatRTF,
			data:   []byte(`{\rtf1 Body{\pict\pngblip 89504e47}}`),
			status: StatusPartial, reason: ReasonImages, want: []string{"Body"},
		},
		{
			name: "docx chart and diagram text", format: FormatDOCX,
			data: docx(t, wPara("Body"),
				zipEntry{"word/charts/chart1.xml", `<c:chartSpace xmlns:c="c" xmlns:a="a"><c:title><a:t>Chart words</a:t></c:title><c:v>42</c:v></c:chartSpace>`},
				zipEntry{"word/diagrams/data1.xml", `<dgm:dataModel xmlns:dgm="d" xmlns:a="a"><dgm:pt><a:t>Diagram words</a:t></dgm:pt></dgm:dataModel>`}),
			status: StatusRead, want: []string{"Body", "Chart words", "42", "Diagram words"},
		},
		{
			name: "docx picture", format: FormatDOCX,
			data:   docx(t, wPara("Body"), zipEntry{"word/media/image1.png", media}),
			status: StatusPartial, reason: ReasonImages, want: []string{"Body"},
		},
		{
			name: "docx icon and thumbnail", format: FormatDOCX,
			data:   docx(t, wPara("Body"), zipEntry{"word/media/image1.png", "\x89PNG"}, zipEntry{"docProps/thumbnail.jpeg", media}),
			status: StatusRead, want: []string{"Body"},
		},
		{
			name: "docx embedded workbook", format: FormatDOCX,
			data:   docx(t, wPara("Body"), zipEntry{"word/embeddings/Microsoft_Excel_Worksheet.xlsx", "PK"}),
			status: StatusPartial, reason: ReasonEmbedded, want: []string{"Body"},
		},
		{
			name: "pptx comment", format: FormatPPTX,
			data: buildZip(t,
				zipEntry{"ppt/presentation.xml", "<p/>"},
				zipEntry{"ppt/slides/slide1.xml", `<p:sld ` + aNS + `><a:p><a:r><a:t>Slide</a:t></a:r></a:p></p:sld>`},
				zipEntry{"ppt/comments/comment1.xml", `<p:cmLst xmlns:p="p"><p:cm><p:text>Comment words</p:text></p:cm></p:cmLst>`}),
			status: StatusRead, want: []string{"Slide", "Comment words"},
		},
		{name: "pdf text beside a picture", format: FormatPDF, data: textImagePDF(640, 480), status: StatusPartial, reason: ReasonImages, want: []string{"Caption"}},
		{name: "pdf text beside an icon", format: FormatPDF, data: textImagePDF(12, 12), status: StatusRead, want: []string{"Caption"}},
		{name: "pdf outlined text", format: FormatPDF, data: outlinedPDF(), status: StatusPartial, reason: ReasonGlyphs},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got := Extract(Input{Data: r.data, Format: r.format}, Limits{})
			if got.Status != r.status || got.Reason != r.reason {
				t.Fatalf("status %s/%s, want %s/%s (text %q)", got.Status, got.Reason, r.status, r.reason, got.Text)
			}
			for _, w := range r.want {
				if !strings.Contains(got.Text, w) {
					t.Errorf("text %q does not contain %q", got.Text, w)
				}
			}
		})
	}
}

// textImagePDF is a page of text and one w x h image.
func textImagePDF(w, h int) []byte {
	return buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Resources << /Font << /F1 6 0 R >> /XObject << /Im1 5 0 R >> >> /Contents 4 0 R >>"},
		{num: 4, body: "<< >>", data: []byte("BT /F1 9 Tf (Caption) Tj ET q 100 0 0 100 0 0 cm /Im1 Do Q")},
		{num: 5, body: "<< /Type /XObject /Subtype /Image /Width " + itoa(w) + " /Height " + itoa(h) + " /BitsPerComponent 8 /ColorSpace /DeviceGray >>", data: []byte{0}},
		{num: 6, body: "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"},
	}, 1, "")
}

// outlinedPDF is a page of no text and the curves of outlined glyphs.
func outlinedPDF() []byte {
	return buildPDF("", []pdfObj{
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		{num: 3, body: "<< /Type /Page /Contents 4 0 R >>"},
		{num: 4, body: "<< >>", data: []byte("0 0 m " + strings.Repeat("1 2 3 4 5 6 c ", 1200) + "f"), zip: true},
	}, 1, "")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
