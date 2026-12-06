package docextract

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// xmlsafe.go - the one XML reader every XML-based format uses. encoding/xml
// in strict mode never expands an entity it does not know (the five
// predefined ones and character references only) and never fetches an
// external one; a DOCTYPE that declares an entity is refused outright
// (ReasonEntity), so a billion-laughs or external-entity file is malformed,
// never expanded. Element nesting is bounded (MaxXMLDepth), and a declared
// encoding other than UTF-8 is refused (no CharsetReader).

// xmlAttr is an element attribute.
type xmlAttr = xml.Attr

// xmlHandler receives one document's events. start and end get the element's
// local name and attributes (start only); text gets character data.
type xmlHandler struct {
	start func(local string, attrs []xml.Attr)
	end   func(local string)
	text  func(s string)
}

// walkXML streams data through h under o's bounds. A bound o reports stops
// the walk with errStop.
func walkXML(data []byte, o *out, h xmlHandler) error {
	// The decoder pulls its input through the meter (meteredReader): each
	// byte is weighed and held as it is pulled, so the clock and the held
	// bound reach inside a token of megabytes. What a token pulled is held
	// three times over (the decoder's buffer keeps its old and its doubled
	// copy while it grows) until the next token replaces it.
	in := newMeteredReader(data, o.meter, 3)
	d := xml.NewDecoder(in)
	d.Strict = true
	d.CharsetReader = func(string, io.Reader) (io.Reader, error) {
		return nil, errors.New("docextract: xml encoding other than UTF-8")
	}
	depth := 0
	// span is what the current token keeps live (the decoder's copy of
	// it, its attributes, the string made of its text), held on the meter
	// until the next token replaces it.
	var span int64
	defer func() { o.release(span) }()
	for {
		tok, err := d.Token()
		o.release(span)
		span = in.take()
		// One unit per token visited; its bytes were weighed as pulled.
		if !o.tick() {
			return errStop
		}
		if errors.Is(err, io.EOF) {
			if depth != 0 {
				return malformed(ReasonFormat)
			}
			return nil
		}
		if err != nil {
			return malformed(ReasonFormat)
		}
		switch t := tok.(type) {
		case xml.Directive:
			if strings.Contains(strings.ToUpper(string(t)), "ENTITY") {
				return malformed(ReasonEntity)
			}
		case xml.StartElement:
			depth++
			if depth > o.lim.MaxXMLDepth {
				return malformed(ReasonDepth)
			}
			if h.start != nil {
				h.start(t.Name.Local, t.Attr)
			}
		case xml.EndElement:
			depth--
			if h.end != nil {
				h.end(t.Name.Local)
			}
		case xml.CharData:
			if h.text != nil {
				// No reader keeps more than MaxChars of text, so no more
				// of one token is copied (r4 sweep: a 60 MB token was
				// copied whole).
				h.text(string(cutUTF8(t, o.lim.MaxChars)))
			}
		}
		if o.stopped {
			return errStop
		}
	}
}

// cutUTF8 is b cut to at most n bytes on a rune boundary.
func cutUTF8(b []byte, n int) []byte {
	if len(b) <= n {
		return b
	}
	for n > 0 && !utf8.RuneStart(b[n]) {
		n--
	}
	return b[:n]
}

// attr is the value of the attribute with local name local ("" when absent).
func attr(attrs []xml.Attr, local string) string {
	for _, a := range attrs {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

// textCollector is the common XML text rule: character data is text only
// inside an element whose local name is in textElems (nested counts), an
// element in tabElems writes a tab, one in breakElems a newline, and the end
// of one in blockElems ends a line. skipElems drop everything inside them.
type textCollector struct {
	o          *out
	textElems  map[string]bool
	tabElems   map[string]bool
	breakElems map[string]bool
	blockElems map[string]bool
	skipElems  map[string]bool
	// cellEnd, when set, ends a cell (a tab) at the end of these elements.
	cellElems map[string]bool
	// spaceElem writes attr "c" spaces (ODF text:s), or one.
	spaceElem string
	// onStart, when set, sees every element start (a format's own check).
	onStart func(local string)
	inText  int
	inSkip  int
}

func (c *textCollector) handler() xmlHandler {
	return xmlHandler{
		start: func(local string, attrs []xml.Attr) {
			if c.onStart != nil {
				c.onStart(local)
			}
			if c.skipElems[local] {
				c.inSkip++
				return
			}
			if c.inSkip > 0 {
				return
			}
			switch {
			case c.textElems[local]:
				c.inText++
			case c.tabElems[local]:
				c.o.write("\t")
			case c.breakElems[local]:
				c.o.write("\n")
			case c.spaceElem != "" && local == c.spaceElem:
				n := 1
				if v := attr(attrs, "c"); v != "" {
					n = atoiBounded(v, 1, 64)
				}
				c.o.write(strings.Repeat(" ", n))
			}
		},
		end: func(local string) {
			if c.skipElems[local] {
				c.inSkip--
				return
			}
			if c.inSkip > 0 {
				return
			}
			switch {
			case c.textElems[local]:
				c.inText--
			case c.blockElems[local]:
				c.o.newline()
			case c.cellElems[local]:
				c.o.write("\t")
			}
		},
		text: func(s string) {
			if c.inText > 0 && c.inSkip == 0 {
				c.o.write(s)
			}
		},
	}
}

// atoiBounded parses a small decimal, def when it does not parse, clamped to
// [0, hi].
func atoiBounded(s string, def, hi int) int {
	n := 0
	if s == "" {
		return def
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return def
		}
		n = n*10 + int(r-'0')
		if n > hi {
			return hi
		}
	}
	return n
}

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}
