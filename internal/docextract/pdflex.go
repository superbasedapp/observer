package docextract

import (
	"bytes"
	"errors"
	"strconv"
)

// pdflex.go - the PDF object lexer and parser: names, literal and hex
// strings, numbers, arrays, dictionaries, indirect references and bare
// keywords (content-stream operators). Nesting is bounded (MaxNesting); a
// string or name is bounded by the input it is read from.

type (
	pdfName    string
	pdfString  []byte
	pdfArray   []any
	pdfDict    map[string]any
	pdfKeyword string
	pdfRef     struct{ num, gen int }
	pdfStream  struct {
		dict pdfDict
		raw  []byte
	}
)

var (
	errPDFSyntax = errors.New("docextract: pdf syntax")
	errPDFDepth  = errors.New("docextract: pdf nesting over the bound")
	errPDFEOF    = errors.New("docextract: pdf end of data")
	// errPDFValues is a lexer whose value the document's meter would not
	// hold (MaxHeldBytes: the read stopped, ReasonBytes).
	errPDFValues = errors.New("docextract: pdf values over the bound")
)

// What one value the lexer builds keeps live, in bytes, as the document's
// meter charges it (meter.hold). Every value is an allocation (an interface
// slot and, for a number, a boxed float), so a few bytes of "0 " build tens
// of bytes of values: the meter bounds what the whole read keeps (the
// indexed objects, every interpreter frame's operands, every CMap's), not a
// count per lexer (r4 B2: a per-frame count was multiplied by nesting).
const (
	costValue  = 16  // the interface slot a value takes in its container or on the operand stack
	costNumber = 8   // a boxed float64
	costRef    = 16  // a boxed reference
	costStr    = 24  // a string or byte-slice header
	costArray  = 24  // an array's slice header
	costElem   = 16  // an array element's share of the slice's growth by doubling
	costDict   = 288 // a map with its first group of slots
	costEntry  = 80  // a map entry past the first group, with the map's growth
	dictGroup  = 8   // the entries a map's first group holds
)

// Lexer bounds on what one token keeps.
const (
	// maxKeywordLen is the longest bare keyword kept (the longest a CMap
	// or content stream uses is "begincodespacerange", 19 bytes): a longer
	// run of regular bytes is longKeyword, never copied.
	maxKeywordLen = 32
	// maxNameLen is the most bytes of a name kept.
	maxNameLen = 1024
	// maxLiteralNest bounds the parentheses nested in a literal string.
	maxLiteralNest = 4096
	// maxArrayLen is the most elements of one array kept.
	maxArrayLen = 1 << 20
)

// longKeyword stands for a bare keyword longer than maxKeywordLen.
const longKeyword = pdfKeyword("")

// pdfLexer reads objects from b starting at p. Every value it builds is
// held on the document's meter, and the bytes it walks are charged there as
// work; a lexer never builds a value the meter refused.
type pdfLexer struct {
	b        []byte
	p        int
	depth    int
	maxDepth int
	// m is the document's meter.
	m *meter
	// mark is where the bytes last charged as work end.
	mark int
	// charged is what this lexer has held on m since its last drop: an
	// interpreter drops it when it drops its operands.
	charged int64
	// refused: the meter refused a hold (errPDFValues, never errStop).
	refused bool
}

// newLexer is a lexer over b from p, drawing from m, nesting at most
// MaxNesting.
func newLexer(b []byte, p int, m *meter) *pdfLexer {
	return &pdfLexer{b: b, p: p, mark: p, maxDepth: m.lim.MaxNesting, m: m}
}

// charge holds n bytes for a value this lexer builds.
func (l *pdfLexer) charge(n int64) bool {
	if !l.m.hold(n) {
		l.refused = true
		return false
	}
	l.charged += n
	return true
}

// drop releases every value this lexer held since its last drop: the
// caller dropped them.
func (l *pdfLexer) drop() {
	l.m.release(l.charged)
	l.charged = 0
}

// keep hands what this lexer held since its last drop to the caller, which
// keeps the values (and their charge) for the rest of the read: a later
// drop no longer releases them.
func (l *pdfLexer) keep() int64 {
	n := l.charged
	l.charged = 0
	return n
}

// stopErr is the error a lexer returns once the meter stopped it:
// errPDFValues when it refused a value, else errStop (the deadline or
// another bound).
func (l *pdfLexer) stopErr() error {
	if l.refused {
		return errPDFValues
	}
	return errStop
}

// walked charges the bytes walked since the last charge as work.
func (l *pdfLexer) walked() bool {
	if l.p <= l.mark {
		return !l.m.stopped
	}
	ok := l.m.scanned(l.p - l.mark)
	l.mark = l.p
	return ok
}

func isPDFSpace(c byte) bool {
	return c == 0 || c == '\t' || c == '\n' || c == '\f' || c == '\r' || c == ' '
}

func isPDFDelim(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func isPDFRegular(c byte) bool { return !isPDFSpace(c) && !isPDFDelim(c) }

// skipSpace skips white space and comments.
func (l *pdfLexer) skipSpace() {
	for l.p < len(l.b) {
		c := l.b[l.p]
		if isPDFSpace(c) {
			l.p++
			continue
		}
		if c == '%' {
			for l.p < len(l.b) && l.b[l.p] != '\n' && l.b[l.p] != '\r' {
				l.p++
			}
			continue
		}
		return
	}
}

// value reads one object: a number followed by "G R" is a reference.
func (l *pdfLexer) value() (any, error) {
	v, err := l.token()
	if err != nil {
		return nil, err
	}
	n, ok := v.(float64)
	if !ok || n != float64(int64(n)) || n < 0 {
		return v, nil
	}
	save := l.p
	l.skipSpace()
	if gen, ok := l.intAhead(); ok {
		l.skipSpace()
		if l.p < len(l.b) && l.b[l.p] == 'R' && (l.p+1 == len(l.b) || !isPDFRegular(l.b[l.p+1])) {
			l.p++
			if !l.charge(costRef) {
				return nil, l.stopErr()
			}
			return pdfRef{num: int(n), gen: gen}, nil
		}
	}
	l.p = save
	return v, nil
}

// intAhead reads a non-negative integer at p (advancing only on success).
func (l *pdfLexer) intAhead() (int, bool) {
	s := l.p
	for l.p < len(l.b) && l.b[l.p] >= '0' && l.b[l.p] <= '9' && l.p-s < 10 {
		l.p++
	}
	if l.p == s || (l.p < len(l.b) && isPDFRegular(l.b[l.p])) {
		l.p = s
		return 0, false
	}
	n, err := strconv.Atoi(string(l.b[s:l.p]))
	if err != nil {
		l.p = s
		return 0, false
	}
	return n, true
}

// token reads one object without reference folding at the top level.
func (l *pdfLexer) token() (any, error) {
	if !l.walked() || !l.charge(costValue) {
		return nil, l.stopErr()
	}
	l.skipSpace()
	if l.p >= len(l.b) {
		return nil, errPDFEOF
	}
	c := l.b[l.p]
	switch {
	case c == '/':
		return l.name()
	case c == '(':
		return l.literal()
	case c == '<':
		if l.p+1 < len(l.b) && l.b[l.p+1] == '<' {
			return l.dict()
		}
		return l.hex()
	case c == '[':
		return l.array()
	case c == ']' || c == '>' || c == ')' || c == '}' || c == '{':
		l.p++
		return pdfKeyword(string(c)), nil
	case c == '+' || c == '-' || c == '.' || (c >= '0' && c <= '9'):
		return l.number()
	}
	s := l.p
	for l.p < len(l.b) && isPDFRegular(l.b[l.p]) {
		l.p++
	}
	if l.p == s {
		l.p++
		return nil, errPDFSyntax
	}
	if l.p-s > maxKeywordLen {
		// No operator or keyword is this long: the bytes are never copied
		// (r4 sweep: an offset into a long run of regular bytes copied the
		// run).
		return longKeyword, nil
	}
	switch kw := string(l.b[s:l.p]); kw {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null":
		return nil, nil
	default:
		if !l.charge(costStr + int64(len(kw))) {
			return nil, l.stopErr()
		}
		return pdfKeyword(kw), nil
	}
}

// name reads a name. At most maxNameLen bytes of it are kept (the
// specification's own limit is 127): the rest is scanned past, never
// copied.
func (l *pdfLexer) name() (any, error) {
	l.p++ // '/'
	s := l.p
	for l.p < len(l.b) && isPDFRegular(l.b[l.p]) && l.b[l.p] != '#' {
		l.p++
	}
	if l.p == len(l.b) || !isPDFRegular(l.b[l.p]) {
		// No escape: one copy of the bytes kept, nothing else built.
		n := min(l.p, s+maxNameLen) - s
		if !l.charge(costStr + int64(n)) {
			return nil, l.stopErr()
		}
		return pdfName(l.b[s : s+n]), nil
	}
	// An escaped name: a buffer and the string made of it, each at most
	// maxNameLen bytes.
	if !l.charge(costStr + 2*maxNameLen) {
		return nil, l.stopErr()
	}
	l.p = s
	var b bytes.Buffer
	for l.p < len(l.b) && isPDFRegular(l.b[l.p]) {
		c := l.b[l.p]
		if c == '#' && l.p+2 < len(l.b) {
			if v, err := strconv.ParseUint(string(l.b[l.p+1:l.p+3]), 16, 8); err == nil {
				if b.Len() < maxNameLen {
					b.WriteByte(byte(v))
				}
				l.p += 3
				continue
			}
		}
		if b.Len() < maxNameLen {
			b.WriteByte(c)
		}
		l.p++
	}
	return pdfName(b.String()), nil
}

func (l *pdfLexer) number() (any, error) {
	s := l.p
	l.p++
	for l.p < len(l.b) && (l.b[l.p] == '.' || (l.b[l.p] >= '0' && l.b[l.p] <= '9')) && l.p-s < 64 {
		l.p++
	}
	if !l.charge(costNumber) {
		return nil, l.stopErr()
	}
	f, err := strconv.ParseFloat(string(l.b[s:l.p]), 64)
	if err != nil {
		// A lone sign or a malformed number reads as zero (readers are
		// lenient here; nothing is gained by refusing).
		return 0.0, nil
	}
	return f, nil
}

// literal reads a literal string. One with no escape is its bytes in the
// buffer the lexer reads, never a copy (r4 N1, N2: a string lexed again for
// each reference to it costs no memory); its capacity is cut at its end, so
// nothing appended to it reaches the buffer.
func (l *pdfLexer) literal() (any, error) {
	l.p++ // '('
	if !l.charge(costStr) {
		return nil, l.stopErr()
	}
	start := l.p
	nest := 1
	for q := l.p; q < len(l.b); q++ {
		c := l.b[q]
		if c == '\\' {
			break
		}
		if c == '(' {
			nest++
			if nest > maxLiteralNest {
				l.p = q + 1
				return nil, errPDFDepth
			}
		}
		if c == ')' {
			nest--
			if nest == 0 {
				l.p = q + 1
				return pdfString(l.b[start:q:q]), nil
			}
		}
		if q == len(l.b)-1 {
			l.p = len(l.b)
			return pdfString(l.b[start:len(l.b):len(l.b)]), nil
		}
	}
	return l.literalEscaped()
}

// literalEscaped reads a literal string that carries escapes, from l.p
// (just past the '('), into one copy sized to the string's span (never
// grown by doubling: a 60 MB string costs 60 MB, not twice that).
func (l *pdfLexer) literalEscaped() (any, error) {
	span := literalSpan(l.b[l.p:])
	// The span is walked twice (sized, then copied): charged as work once
	// here, once as the lexer moves past it.
	if !l.m.scanned(span) || !l.charge(int64(span)) {
		return nil, l.stopErr()
	}
	var b bytes.Buffer
	b.Grow(span)
	nest := 1
	// The copy reads the clock every pullChunk bytes it walks (the v1.49
	// gate: copying a 60 MB string was one step of 0.36 s the clock never
	// saw, seconds under the race detector).
	mark := l.p
	for l.p < len(l.b) {
		if l.p-mark >= pullChunk {
			mark = l.p
			if !l.m.scanned(pullChunk) {
				return nil, l.stopErr()
			}
		}
		c := l.b[l.p]
		l.p++
		switch c {
		case '(':
			nest++
			if nest > maxLiteralNest {
				return nil, errPDFDepth
			}
			b.WriteByte(c)
		case ')':
			nest--
			if nest == 0 {
				return pdfString(b.Bytes()), nil
			}
			b.WriteByte(c)
		case '\\':
			if l.p >= len(l.b) {
				return pdfString(b.Bytes()), nil
			}
			e := l.b[l.p]
			l.p++
			switch e {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case '\r':
				if l.p < len(l.b) && l.b[l.p] == '\n' {
					l.p++
				}
			case '\n':
			case '0', '1', '2', '3', '4', '5', '6', '7':
				v := int(e - '0')
				for k := 0; k < 2 && l.p < len(l.b) && l.b[l.p] >= '0' && l.b[l.p] <= '7'; k++ {
					v = v*8 + int(l.b[l.p]-'0')
					l.p++
				}
				b.WriteByte(byte(v))
			default:
				b.WriteByte(e)
			}
		default:
			b.WriteByte(c)
		}
	}
	return pdfString(b.Bytes()), nil
}

// literalSpan is the bytes of b a literal string's body spans (to its
// closing parenthesis, or the end of b): an upper bound on its decoded
// length.
func literalSpan(b []byte) int {
	nest := 1
	for q := 0; q < len(b); q++ {
		switch b[q] {
		case '\\':
			q++
		case '(':
			nest++
		case ')':
			nest--
			if nest == 0 {
				return q
			}
		}
	}
	return len(b)
}

func (l *pdfLexer) hex() (any, error) {
	l.p++ // '<'
	// Sized once to the digits before the closing '>' (never grown by
	// doubling), and held before it is made.
	span := bytes.IndexByte(l.b[l.p:], '>')
	if span < 0 {
		span = len(l.b) - l.p
	}
	if !l.m.scanned(span) || !l.charge(costStr+int64(span+1)/2) {
		return nil, l.stopErr()
	}
	out := make([]byte, 0, (span+1)/2)
	hi, half := byte(0), false
	mark := l.p // the clock is read every pullChunk bytes decoded
	for l.p < len(l.b) {
		if l.p-mark >= pullChunk {
			mark = l.p
			if !l.m.scanned(pullChunk) {
				return nil, l.stopErr()
			}
		}
		c := l.b[l.p]
		l.p++
		if c == '>' {
			if half {
				out = append(out, hi<<4)
			}
			return pdfString(out), nil
		}
		v, ok := hexVal(c)
		if !ok {
			if isPDFSpace(c) {
				continue
			}
			return nil, errPDFSyntax
		}
		if half {
			out = append(out, hi<<4|v)
		} else {
			hi = v
		}
		half = !half
	}
	return nil, errPDFSyntax
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func (l *pdfLexer) enter() error {
	l.depth++
	if l.depth > l.maxDepth {
		return errPDFDepth
	}
	return nil
}

func (l *pdfLexer) array() (any, error) {
	l.p++ // '['
	if err := l.enter(); err != nil {
		return nil, err
	}
	defer func() { l.depth-- }()
	if !l.charge(costArray) {
		return nil, l.stopErr()
	}
	var arr pdfArray
	for {
		l.skipSpace()
		if l.p >= len(l.b) {
			return arr, nil
		}
		if l.b[l.p] == ']' {
			l.p++
			return arr, nil
		}
		v, err := l.value()
		if err != nil {
			return nil, err
		}
		if len(arr) < maxArrayLen {
			if !l.charge(costElem) {
				return nil, l.stopErr()
			}
			arr = append(arr, v)
		}
	}
}

func (l *pdfLexer) dict() (any, error) {
	l.p += 2 // '<<'
	if err := l.enter(); err != nil {
		return nil, err
	}
	defer func() { l.depth-- }()
	// The map is made on the first entry: an empty dictionary is a nil
	// pdfDict, which reads as one and costs nothing.
	var d pdfDict
	for {
		l.skipSpace()
		if l.p >= len(l.b) {
			return d, nil
		}
		if l.b[l.p] == '>' {
			if l.p+1 < len(l.b) && l.b[l.p+1] == '>' {
				l.p += 2
				return d, nil
			}
			l.p++
			continue
		}
		k, err := l.token()
		if err != nil {
			return nil, err
		}
		key, ok := k.(pdfName)
		if !ok {
			continue
		}
		v, err := l.value()
		if err != nil {
			return nil, err
		}
		if d == nil {
			if !l.charge(costDict) {
				return nil, l.stopErr()
			}
			d = pdfDict{}
		}
		if _, ok := d[string(key)]; !ok && len(d) >= dictGroup && !l.charge(costEntry) {
			return nil, l.stopErr()
		}
		d[string(key)] = v
	}
}
