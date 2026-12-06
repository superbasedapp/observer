package docextract

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// html.go - HTML and XHTML (an HTML file, an EPUB chapter): the text a
// reader sees, plus everything a model reading the raw markup also sees and
// a reader would not (r3 files S3: content the read drops must never be
// reported as read): comments, every attribute value but the structural
// ones (htmlStructuralAttrs: a srcdoc frame's markup, a data-* value, a
// meta description are all read), and the bodies of the elements a browser
// does not render as text (script, style, template, head, svg, math, object,
// iframe, noembed, noframes), each on its own lines. Character references
// are decoded by the tokenizer; nothing is fetched (no image, stylesheet,
// frame or link is followed). The tokenizer's buffer is bounded.

// htmlRaw are the elements whose content a browser does not render as
// text: read on lines of their own, so code and markup never run into the
// prose around them.
var htmlRaw = set("script", "style", "template", "head", "svg", "math", "object", "iframe", "noembed", "noframes")

// htmlStructuralAttrs are the attributes whose values name structure or a
// location, not text: the only ones not read.
var htmlStructuralAttrs = set("class", "id", "href", "src", "srcset", "rel", "type", "lang", "dir", "width", "height",
	"charset", "http-equiv", "xmlns", "role", "tabindex", "target", "colspan", "rowspan", "align", "valign",
	"border", "cellpadding", "cellspacing", "for", "name", "method", "action", "media", "sizes", "crossorigin",
	"integrity", "loading", "decoding", "referrerpolicy", "async", "defer", "nonce", "span", "start", "scope")

// htmlBlock are the elements that end a line.
var htmlBlock = set("p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "blockquote",
	"section", "article", "header", "footer", "aside", "nav", "table", "ul", "ol", "dl", "dt", "dd", "hr",
	"title", "figcaption", "caption", "address", "main", "form", "fieldset", "legend")

// htmlCell are the elements that end a cell.
var htmlCell = set("td", "th")

// maxHTMLBuf bounds the tokenizer's buffer (one token).
const maxHTMLBuf = 4 << 20

// extractHTML reads an HTML file.
func extractHTML(data []byte, o *out) error {
	if !o.scanned(len(data)) {
		return errStop
	}
	if !utf8.Valid(data) {
		s, held, ok := decodeTextBytes(data, o.meter)
		defer o.release(held)
		if !ok {
			if o.stopped {
				return errStop
			}
			return &failure{status: StatusMalformed, reason: ReasonNotText}
		}
		// The []byte copy of the text, held while it is read.
		if !o.hold(held) {
			return errStop
		}
		defer o.release(held)
		data = []byte(s)
	}
	return htmlText(data, o)
}

// htmlText writes the text of data (HTML or XHTML).
//
//nolint:gocyclo // one case per token kind and per raw/attribute-bearing element, read top-down like the tokenizer.
func htmlText(data []byte, o *out) error {
	// The tokenizer pulls its input through the meter (meteredReader):
	// each byte is weighed and held as it is pulled, so the clock and the
	// held bound reach inside a tag of megabytes (r4 sweep: such a tag was
	// one unit). What a token pulled is held twice over (the tokenizer's
	// buffer and the strings made of it) until the next token replaces it.
	in := newMeteredReader(data, o.meter, 2)
	z := html.NewTokenizer(in)
	z.SetMaxBuf(maxHTMLBuf)
	raw := 0
	// tok is what the current token keeps live (the tokenizer's copy of
	// it and the strings made of it), held on the meter until the next
	// token replaces it.
	var tok int64
	defer func() { o.release(tok) }()
	for {
		tt := z.Next()
		o.release(tok)
		tok = in.take()
		// One unit per token visited; its bytes were weighed as pulled.
		if !o.tick() {
			return errStop
		}
		switch tt {
		case html.ErrorToken:
			if errors.Is(z.Err(), io.EOF) {
				return nil
			}
			return malformed(ReasonFormat)
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			if htmlRaw[tag] && tt == html.StartTagToken && !isVoid(tag) {
				raw++
				if raw > o.lim.MaxXMLDepth {
					return malformed(ReasonDepth)
				}
				o.newline()
			}
			for hasAttr && !o.stopped {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				if htmlStructuralAttrs[string(k)] || len(bytes.TrimSpace(v)) == 0 {
					continue
				}
				o.space()
				o.write(collapseSpace(string(v)))
				o.space()
			}
			if htmlBlock[tag] {
				o.newline()
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			tag := string(name)
			switch {
			case htmlRaw[tag]:
				if raw > 0 {
					raw--
				}
				o.newline()
			case htmlBlock[tag] || tag == "title":
				o.newline()
			case htmlCell[tag]:
				o.write("\t")
			}
		case html.TextToken:
			if t := collapseSpace(string(z.Text())); t != "" {
				o.write(t)
			}
		case html.CommentToken:
			if t := strings.TrimSpace(string(z.Text())); t != "" {
				o.newline()
				o.write(t)
				o.newline()
			}
		}
		if o.stopped {
			return errStop
		}
	}
}

// isVoid reports an element that never has content.
func isVoid(tag string) bool {
	switch tag {
	case "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr":
		return true
	}
	return false
}

// collapseSpace folds runs of white space into one space, keeping a single
// leading or trailing one.
func collapseSpace(s string) string {
	if strings.TrimSpace(s) == "" {
		if s == "" {
			return ""
		}
		return " "
	}
	var b strings.Builder
	space := false
	for _, r := range s {
		switch r {
		case ' ', '\t', '\n', '\r', '\f':
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		} else if space {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	if space {
		b.WriteByte(' ')
	}
	return b.String()
}
