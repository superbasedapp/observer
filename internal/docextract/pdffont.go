package docextract

import (
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/charmap"
)

// pdffont.go - from the bytes a PDF content stream shows to text: a font's
// ToUnicode CMap when it has one, else its simple encoding (a base encoding
// plus Differences glyph names), else a composite font's predefined UCS-2 /
// UTF-16 CMap. A composite font with only Identity-H and no ToUnicode has
// no Unicode mapping: its glyphs are counted as undecodable (the read is
// then partial, ReasonGlyphs). The font program itself is never read.

// Bounds on one ToUnicode CMap.
const (
	maxCMapEntries = 1 << 17
	maxCMapRanges  = 1 << 14
	// maxCMapDst bounds one destination string, in bytes: the PDF
	// specification's own limit (512 bytes, 256 UTF-16 units). A longer
	// destination is refused (the code then has no mapping), so one code
	// can never expand into more than a few hundred bytes of text (B2).
	maxCMapDst = 512
)

// toUnicode is a parsed ToUnicode CMap. Codespace and bfrange ranges are
// kept per code length, sorted by their low code and made disjoint at parse
// time, so a lookup is a binary search, never a scan of every range (B2).
type toUnicode struct {
	lens   []int             // code lengths in bytes, ascending
	spaces map[int][]span    // codespace ranges per code length, sorted, merged
	chars  map[uint64]string // bfchar, keyed by code<<3 | length
	ranges map[int][]cmapRange
}

// span is a closed code interval.
type span struct{ lo, hi uint32 }

type cmapRange struct {
	lo, hi uint32
	n      int      // code length, in bytes
	first  uint32   // the range's declared low code: offsets count from it
	base   []uint16 // UTF-16 of first's destination (incremented across the range)
	arr    []string // or an explicit destination per code, from first
}

// pdfFont is how one font's shown bytes become text.
type pdfFont struct {
	cmap     *toUnicode
	twoByte  bool // a composite (Type0) font: 2-byte codes by default
	ucs2     bool // a composite font whose encoding CMap is UCS-2/UTF-16
	identity bool // a composite font with no Unicode mapping
	unmapped bool // a font past the document's font bound: no mapping
	// simple is a simple font's byte -> rune (0: unknown). It may be one
	// of the shared base tables: never written.
	simple *[256]rune
}

// decodeTickEvery is how many codes decode maps between two ticks.
const decodeTickEvery = 64

// decode is the text of shown bytes and how many codes had no mapping. It
// stops once the text is longer than room bytes (the caller's char bound
// cuts it there, so nothing past the bound is ever built, B2), and charges
// the meter one unit every decodeTickEvery codes (it stops when the meter
// does). The text it returns is held by the caller's write.
//
//nolint:gocyclo // one branch per font kind, each with the same two stops.
func (f *pdfFont) decode(b []byte, room int, m *meter) (string, int) {
	var sb strings.Builder
	bad := 0
	full := func(k int) bool {
		if sb.Len() > room {
			return true
		}
		return k%decodeTickEvery == decodeTickEvery-1 && !m.tick()
	}
	if f.cmap != nil {
		for i, k := 0, 0; i < len(b); k++ {
			if full(k) {
				break
			}
			n := f.cmap.codeLen(b[i:], f.twoByte)
			code := uint32(0)
			for j := 0; j < n; j++ {
				code = code<<8 | uint32(b[i+j])
			}
			i += n
			if f.cmap.lookup(code, n, &sb) {
				continue
			}
			if f.simple != nil && n == 1 && f.simple[code] != 0 {
				sb.WriteRune(f.simple[code])
				continue
			}
			bad++
		}
		return sb.String(), bad
	}
	switch {
	case f.ucs2:
		for i, k := 0, 0; i+1 < len(b); i, k = i+2, k+1 {
			if full(k) {
				break
			}
			sb.WriteRune(rune(uint16(b[i])<<8 | uint16(b[i+1])))
		}
		return sb.String(), 0
	case f.identity:
		return "", (len(b) + 1) / 2
	case f.unmapped:
		return "", len(b)
	}
	table := f.simple
	if table == nil {
		table = &winAnsiTable
	}
	for k, c := range b {
		if full(k) {
			break
		}
		r := table[c]
		if r == 0 {
			bad++
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String(), bad
}

// codeLen is the length of the code at the start of b.
func (c *toUnicode) codeLen(b []byte, twoByte bool) int {
	if len(c.lens) > 0 {
		for _, n := range c.lens {
			if n > len(b) {
				break
			}
			if findSpan(c.spaces[n], beUint(b[:n])) {
				return n
			}
		}
		return min(len(b), c.lens[0])
	}
	if twoByte && len(b) >= 2 {
		return 2
	}
	return 1
}

// findSpan reports whether code falls in one of the sorted, disjoint spans.
func findSpan(spans []span, code uint32) bool {
	i := sort.Search(len(spans), func(i int) bool { return spans[i].hi >= code })
	return i < len(spans) && spans[i].lo <= code
}

// lookup writes the text of one code to sb; false when the CMap does not
// map it.
func (c *toUnicode) lookup(code uint32, n int, sb *strings.Builder) bool {
	if s, ok := c.chars[uint64(code)<<3|uint64(n)]; ok {
		sb.WriteString(s)
		return true
	}
	rs := c.ranges[n]
	i := sort.Search(len(rs), func(i int) bool { return rs[i].hi >= code })
	if i >= len(rs) || rs[i].lo > code {
		return false
	}
	r := rs[i]
	off := code - r.first
	if r.arr != nil {
		if int(off) < len(r.arr) {
			sb.WriteString(r.arr[off])
			return true
		}
		return false
	}
	var buf [maxCMapDst / 2]uint16
	u := append(buf[:0], r.base...)
	u[len(u)-1] += uint16(off)
	for _, ru := range utf16.Decode(u) {
		sb.WriteRune(ru)
	}
	return true
}

// CMap entry costs, in retained bytes, charged to the document's CMap room
// (r4 S-b): a bfchar entry (a map slot and its string) and a bfrange (its
// struct and slice headers), each plus its destination's bytes.
const (
	cmapCharCost  = 48
	cmapRangeCost = 96
	cmapElemCost  = 16
)

// parseToUnicode parses a ToUnicode CMap's codespace, bfchar and bfrange
// sections (the rest of the CMap program is ignored, never run). Its lexer
// draws from the document's meter: every token's bytes are charged as
// work, and the operands of a section are held until its keyword drops
// them (r5: no budget of its own). room is what every CMap of the document
// may still keep, in retained bytes: an entry past it is not kept (the
// code then has no mapping), however many CMaps the document names (r4
// S-b); what is kept is held on the meter for the rest of the read.
//
//nolint:gocyclo // one case per CMap section keyword, each with its own bounds check.
func parseToUnicode(data []byte, m *meter, room *int) *toUnicode {
	c := &toUnicode{chars: map[uint64]string{}, spaces: map[int][]span{}, ranges: map[int][]cmapRange{}}
	l := newLexer(data, 0, m)
	defer l.drop()
	keep := func(cost int) bool {
		if *room < cost || !m.hold(int64(cost)) {
			*room = 0
			return false
		}
		*room -= cost
		return true
	}
	var spaces, ranges []cmapRange
	var operands []any
	for steps := 0; steps < 4*maxCMapEntries; steps++ {
		v, err := l.token()
		if err != nil {
			break
		}
		kw, isKW := v.(pdfKeyword)
		if !isKW {
			if len(operands) < 3*maxCMapEntries {
				operands = append(operands, v)
			}
			continue
		}
		switch kw {
		case "endcodespacerange":
			for i := 0; i+1 < len(operands); i += 2 {
				lo, ok1 := operands[i].(pdfString)
				hi, ok2 := operands[i+1].(pdfString)
				if !ok1 || !ok2 || len(lo) == 0 || len(lo) > 4 || len(lo) != len(hi) || len(spaces) >= maxCMapRanges || !keep(cmapRangeCost) {
					continue
				}
				spaces = append(spaces, cmapRange{lo: beUint(lo), hi: beUint(hi), n: len(lo)})
			}
		case "endbfchar":
			for i := 0; i+1 < len(operands); i += 2 {
				src, ok1 := operands[i].(pdfString)
				dst, ok2 := operands[i+1].(pdfString)
				if !ok1 || !ok2 || len(src) == 0 || len(src) > 4 || len(dst) > maxCMapDst || len(c.chars) >= maxCMapEntries {
					continue
				}
				if !keep(cmapCharCost + len(dst)) {
					continue
				}
				c.chars[uint64(beUint(src))<<3|uint64(len(src))] = utf16BEString(dst)
			}
		case "endbfrange":
			for i := 0; i+2 < len(operands); i += 3 {
				if len(ranges) >= maxCMapRanges || !keep(bfRangeCost(operands[i+2])) {
					continue
				}
				if r, ok := bfRange(operands[i], operands[i+1], operands[i+2]); ok {
					ranges = append(ranges, r)
				}
			}
		}
		// The section's operands are dropped (what was kept was copied
		// and held above).
		clear(operands)
		operands = operands[:0]
		l.drop()
	}
	c.index(spaces, ranges)
	return c
}

// bfRangeCost is the retained bytes one bfrange with destination dst may
// keep (charged before it is built, so a range refused later still counts).
func bfRangeCost(dst any) int {
	cost := cmapRangeCost
	switch v := dst.(type) {
	case pdfString:
		cost += len(v)
	case pdfArray:
		for _, x := range v {
			s, _ := x.(pdfString)
			cost += cmapElemCost + len(s)
		}
	}
	return cost
}

// bfRange is one bfrange entry (lo, hi, destination), false when it is not
// well formed: codes of 1 to 4 bytes and equal length, hi >= lo, and a
// destination string (or every string of a destination array) of at most
// maxCMapDst bytes.
func bfRange(loV, hiV, dstV any) (cmapRange, bool) {
	lo, ok1 := loV.(pdfString)
	hi, ok2 := hiV.(pdfString)
	if !ok1 || !ok2 || len(lo) == 0 || len(lo) > 4 || len(lo) != len(hi) {
		return cmapRange{}, false
	}
	r := cmapRange{lo: beUint(lo), hi: beUint(hi), n: len(lo)}
	r.first = r.lo
	if r.hi < r.lo {
		return cmapRange{}, false
	}
	switch dst := dstV.(type) {
	case pdfString:
		if len(dst) == 0 || len(dst) > maxCMapDst {
			return cmapRange{}, false
		}
		r.base = utf16Units(dst)
	case pdfArray:
		// Only the codes the range spans can be looked up: entries past it
		// are never kept.
		keep := min(uint64(len(dst)), uint64(r.hi-r.lo)+1)
		r.arr = make([]string, 0, keep)
		for _, x := range dst[:keep] {
			s, _ := x.(pdfString)
			if len(s) > maxCMapDst {
				return cmapRange{}, false
			}
			r.arr = append(r.arr, utf16BEString(s))
		}
	default:
		return cmapRange{}, false
	}
	return r, true
}

// index groups the parsed codespace and bfrange ranges by code length,
// sorted by low code. Codespace ranges are merged; bfrange ranges are made
// disjoint, a code covered twice keeping the range with the lower low code
// (the first declared on a tie): a later overlapping range is clipped to
// the codes after the earlier one's end, or dropped when it adds none.
func (c *toUnicode) index(spaces, ranges []cmapRange) {
	byLo := func(rs []cmapRange) {
		sort.SliceStable(rs, func(i, j int) bool {
			if rs[i].n != rs[j].n {
				return rs[i].n < rs[j].n
			}
			return rs[i].lo < rs[j].lo
		})
	}
	byLo(spaces)
	for _, r := range spaces {
		cur := c.spaces[r.n]
		if k := len(cur) - 1; k >= 0 && (r.lo <= cur[k].hi || cur[k].hi != math.MaxUint32 && r.lo == cur[k].hi+1) {
			cur[k].hi = max(cur[k].hi, r.hi)
			continue
		}
		if len(cur) == 0 {
			c.lens = append(c.lens, r.n)
		}
		c.spaces[r.n] = append(cur, span{lo: r.lo, hi: r.hi})
	}
	byLo(ranges)
	for _, r := range ranges {
		cur := c.ranges[r.n]
		if k := len(cur) - 1; k >= 0 && r.lo <= cur[k].hi {
			if r.hi <= cur[k].hi {
				continue
			}
			r.lo = cur[k].hi + 1
		}
		c.ranges[r.n] = append(cur, r)
	}
}

// beUint is a big-endian code of up to 4 bytes.
func beUint(b []byte) uint32 {
	v := uint32(0)
	for _, c := range b {
		v = v<<8 | uint32(c)
	}
	return v
}

// utf16Units is b as UTF-16BE units (an odd trailing byte is its own unit).
func utf16Units(b []byte) []uint16 {
	u := make([]uint16, 0, (len(b)+1)/2)
	for i := 0; i < len(b); i += 2 {
		if i+1 < len(b) {
			u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
		} else {
			u = append(u, uint16(b[i]))
		}
	}
	return u
}

// utf16BEString decodes a CMap destination.
func utf16BEString(b []byte) string {
	if len(b) == 1 {
		return string(rune(b[0]))
	}
	return string(utf16.Decode(utf16Units(b)))
}

// textStringChunk is the bytes pdfTextString decodes between two ticks.
const textStringChunk = 64 * workUnit

// pdfTextString decodes a PDF text string (an annotation's contents): a
// UTF-16BE or UTF-8 byte order mark, else PDFDocEncoding (read as
// Windows-1252, which agrees on the printable range). It stops once the
// text is longer than room bytes (nothing past the char bound is built),
// and charges the meter per chunk of input it walks (it stops when the
// meter does): a string of megabytes that decodes to nothing is still
// weighed (r4 N4).
func pdfTextString(b []byte, room int, m *meter) string {
	var sb strings.Builder
	next := textStringChunk
	walked := func(i int) bool {
		if sb.Len() > room {
			return false
		}
		if i >= next {
			next = i + textStringChunk
			return m.scanned(textStringChunk)
		}
		return true
	}
	switch {
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		u := b[2:]
		for i := 0; i+1 < len(u) && walked(i); i += 2 {
			r := rune(uint16(u[i])<<8 | uint16(u[i+1]))
			if utf16.IsSurrogate(r) && i+3 < len(u) {
				if p := utf16.DecodeRune(r, rune(uint16(u[i+2])<<8|uint16(u[i+3]))); p != utf8.RuneError {
					sb.WriteRune(p)
					i += 2
					continue
				}
			}
			sb.WriteRune(r)
		}
		if len(u)%2 == 1 && sb.Len() <= room {
			// An odd trailing byte is its own unit (utf16Units).
			sb.WriteRune(rune(u[len(u)-1]))
		}
		return sb.String()
	case len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF:
		u := b[3:]
		for i := 0; i < len(u) && walked(i); {
			r, n := utf8.DecodeRune(u[i:])
			if r != utf8.RuneError || n > 1 {
				sb.WriteRune(r)
			}
			i += n
		}
		return sb.String()
	}
	for i, c := range b {
		if !walked(i) {
			break
		}
		if r := winAnsiTable[c]; r != 0 {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// Single-byte base encodings.
var (
	winAnsiTable  = singleByteTable(charmap.Windows1252)
	macRomanTable = singleByteTable(charmap.Macintosh)
)

// singleByteTable is a code page's printable runes (controls other than tab,
// line feed and carriage return unmapped).
func singleByteTable(cm *charmap.Charmap) [256]rune {
	var t [256]rune
	for i := 0; i < 256; i++ {
		r := cm.DecodeByte(byte(i))
		if r == utf8.RuneError || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7F {
			continue
		}
		t[i] = r
	}
	return t
}

// simpleEncoding is a simple font's byte table from its Encoding entry. A
// font with no Differences shares the base table (r4 N3: a 1 KiB table was
// copied per font); one with Differences gets its own, built once per
// encoding dictionary and ticked as the array is walked (many fonts may
// name one array of a million entries).
func (d *pdfDoc) simpleEncoding(font pdfDict) *[256]rune {
	base := &winAnsiTable
	enc := d.resolve(font["Encoding"])
	baseName := enc
	ed, isDict := enc.(pdfDict)
	if isDict {
		baseName = d.resolve(ed["BaseEncoding"])
	}
	if n, ok := baseName.(pdfName); ok && n == "MacRomanEncoding" {
		base = &macRomanTable
	}
	if !isDict {
		return base
	}
	diffs, ok := d.resolve(ed["Differences"]).(pdfArray)
	if !ok {
		return base
	}
	key := reflect.ValueOf(ed).Pointer()
	if t, ok := d.encodings[key]; ok {
		return t
	}
	if !d.o.hold(costTable + costEntry) {
		return base
	}
	t := *base
	code := 0
	for _, x := range diffs {
		if !d.o.tick() {
			break
		}
		switch v := d.resolve(x).(type) {
		case float64:
			code = int(v)
		case pdfName:
			if code >= 0 && code < 256 {
				t[code] = glyphRune(string(v))
			}
			code++
		}
	}
	d.encodings[key] = &t
	return &t
}

// glyphRune maps a glyph name to its character (0 when unknown): a
// single-character name, uniXXXX, uXXXX[XX], a name from the table, with a
// ".suffix" variant stripped.
func glyphRune(name string) rune {
	if i := strings.IndexByte(name, '.'); i > 0 {
		name = name[:i]
	}
	if r, ok := glyphNames[name]; ok {
		return r
	}
	if utf8.RuneCountInString(name) == 1 {
		r, _ := utf8.DecodeRuneInString(name)
		return r
	}
	hexRune := func(h string) rune {
		v, err := strconv.ParseUint(h, 16, 32)
		if err != nil || !utf8.ValidRune(rune(v)) {
			return 0
		}
		return rune(v)
	}
	switch {
	case strings.HasPrefix(name, "uni") && len(name) == 7:
		return hexRune(name[3:])
	case strings.HasPrefix(name, "u") && len(name) >= 5 && len(name) <= 7:
		return hexRune(name[1:])
	}
	return 0
}

// glyphNames is the Adobe Glyph List subset Latin text uses.
var glyphNames = map[string]rune{
	"space": ' ', "exclam": '!', "quotedbl": '"', "numbersign": '#', "dollar": '$', "percent": '%',
	"ampersand": '&', "quotesingle": '\'', "quoteright": '\u2019', "quoteleft": '\u2018', "parenleft": '(',
	"parenright": ')', "asterisk": '*', "plus": '+', "comma": ',', "hyphen": '-', "minus": '\u2212',
	"period": '.', "slash": '/', "zero": '0', "one": '1', "two": '2', "three": '3', "four": '4', "five": '5',
	"six": '6', "seven": '7', "eight": '8', "nine": '9', "colon": ':', "semicolon": ';', "less": '<',
	"equal": '=', "greater": '>', "question": '?', "at": '@', "bracketleft": '[', "backslash": '\\',
	"bracketright": ']', "asciicircum": '^', "underscore": '_', "grave": '`', "braceleft": '{', "bar": '|',
	"braceright": '}', "asciitilde": '~', "quotedblleft": '\u201C', "quotedblright": '\u201D',
	"quotesinglbase": '\u201A', "quotedblbase": '\u201E', "endash": '\u2013', "emdash": '\u2014',
	"bullet": '\u2022', "ellipsis": '\u2026', "dagger": '\u2020', "daggerdbl": '\u2021', "trademark": '\u2122',
	"copyright": '\u00A9', "registered": '\u00AE', "degree": '\u00B0', "section": '\u00A7', "paragraph": '\u00B6',
	"Euro": '\u20AC', "sterling": '\u00A3', "yen": '\u00A5', "cent": '\u00A2', "fi": '\uFB01', "fl": '\uFB02',
	"ff": '\uFB00', "ffi": '\uFB03', "ffl": '\uFB04', "nbspace": '\u00A0', "periodcentered": '\u00B7',
	"guillemotleft": '\u00AB', "guillemotright": '\u00BB', "exclamdown": '\u00A1', "questiondown": '\u00BF',
	"multiply": '\u00D7', "divide": '\u00F7', "plusminus": '\u00B1', "germandbls": '\u00DF', "dotlessi": '\u0131',
	"AE": '\u00C6', "ae": '\u00E6', "OE": '\u0152', "oe": '\u0153', "Oslash": '\u00D8', "oslash": '\u00F8',
	"Aacute": '\u00C1', "aacute": '\u00E1', "Agrave": '\u00C0', "agrave": '\u00E0', "Acircumflex": '\u00C2',
	"acircumflex": '\u00E2', "Adieresis": '\u00C4', "adieresis": '\u00E4', "Atilde": '\u00C3', "atilde": '\u00E3',
	"Aring": '\u00C5', "aring": '\u00E5', "Ccedilla": '\u00C7', "ccedilla": '\u00E7', "Eacute": '\u00C9',
	"eacute": '\u00E9', "Egrave": '\u00C8', "egrave": '\u00E8', "Ecircumflex": '\u00CA', "ecircumflex": '\u00EA',
	"Edieresis": '\u00CB', "edieresis": '\u00EB', "Iacute": '\u00CD', "iacute": '\u00ED', "Igrave": '\u00CC',
	"igrave": '\u00EC', "Icircumflex": '\u00CE', "icircumflex": '\u00EE', "Idieresis": '\u00CF',
	"idieresis": '\u00EF', "Ntilde": '\u00D1', "ntilde": '\u00F1', "Oacute": '\u00D3', "oacute": '\u00F3',
	"Ograve": '\u00D2', "ograve": '\u00F2', "Ocircumflex": '\u00D4', "ocircumflex": '\u00F4',
	"Odieresis": '\u00D6', "odieresis": '\u00F6', "Otilde": '\u00D5', "otilde": '\u00F5', "Uacute": '\u00DA',
	"uacute": '\u00FA', "Ugrave": '\u00D9', "ugrave": '\u00F9', "Ucircumflex": '\u00DB', "ucircumflex": '\u00FB',
	"Udieresis": '\u00DC', "udieresis": '\u00FC', "Yacute": '\u00DD', "yacute": '\u00FD', "ydieresis": '\u00FF',
	"Ydieresis": '\u0178', "Scaron": '\u0160', "scaron": '\u0161', "Zcaron": '\u017D', "zcaron": '\u017E',
}
