package docextract

import (
	"bytes"
	"errors"
	"math"
	"reflect"
	"sort"
	"strconv"
	"unicode/utf8"
)

// pdf.go - this package's own minimal PDF text reader (no PDF module is
// linked; docs/security.md FILES-READ-1). It indexes every "N G obj"
// object by scanning the file (a broken or hostile cross-reference table is
// never trusted; a later definition wins, as an incremental update does),
// unpacks object streams, refuses an encrypted file (any trailer or
// cross-reference stream with /Encrypt), walks the page tree from the
// catalog (cycle- and depth-guarded, at most MaxPages pages) and runs each
// page's content streams through a text-only interpreter: the text-showing
// operators (Tj, TJ, ' and ") under the font Tf selects, line breaks from
// the positioning operators, form XObjects recursed to MaxNesting, images
// only counted. Annotation contents and form-field values are read too.
//
// A page drawn from images alone (a scan) or text with no Unicode mapping
// makes the read partial (ReasonImages, ReasonGlyphs): the check did not
// read everything a person would.

// pdfDoc is an indexed PDF.
type pdfDoc struct {
	data     []byte
	o        *out
	objs     map[int]any
	trailers []pdfDict
	// fonts caches each font by its dictionary's identity (a referenced or
	// an inline font dictionary alike), so a Tf naming the same font again
	// never re-parses it (S1); cmaps caches each parsed ToUnicode stream.
	fonts   map[uintptr]*pdfFont
	cmaps   map[*pdfStream]*toUnicode
	decoded map[*pdfStream]decodedStream
	// encodings caches each simple font's byte table by its /Encoding
	// dictionary's identity (a Differences array many fonts share is
	// walked once).
	encodings map[uintptr]*[256]rune
	// cmapRoom is the CMap entries (in retained bytes, cmapCost) the
	// document may still keep, across every ToUnicode CMap (r4 S-b).
	cmapRoom int
	// annotSeen is the annotation strings already written, by identity
	// (r4 N4: one string named by every annotation of every page is
	// decoded once).
	annotSeen map[stringID]bool
	// encrypted: a trailer or cross-reference stream carries /Encrypt.
	encrypted bool
}

// decodedStream is a stream's decode, kept whether it succeeded or not (a
// stream that fails is never decoded again for another reference to it).
type decodedStream struct {
	b   []byte
	err error
}

// stringID is a string's identity: where its bytes are and how many.
type stringID struct {
	p *byte
	n int
}

// What the reader's own tables keep live per entry, held on the meter: a
// map entry (an object, a cache slot, a seen mark), a parsed font, a simple
// font's byte table and a page reference.
const (
	costFont  = 64
	costTable = 256 * 4
	costPage  = 48
)

// Per-document bounds on what the reader keeps (r4).
const (
	// maxTrailers bounds the trailers kept (the latest win, as an
	// incremental update's do).
	maxTrailers = 256
	// maxDocFonts bounds the distinct fonts parsed for one document: a
	// font past it has no Unicode mapping (its glyphs are counted as
	// undecodable), so a million inline font dictionaries cost no more
	// than a thousand (N3).
	maxDocFonts = 1024
	// maxDocCMapBytes bounds what every ToUnicode CMap of one document
	// keeps, in retained bytes (cmapCost).
	maxDocCMapBytes = 32 << 20
	// minAnnotSeen is the shortest annotation string remembered as written
	// (a shorter one costs little to decode again).
	minAnnotSeen = 1024
)

// unmappedFont is every font past maxDocFonts: no mapping.
var unmappedFont = &pdfFont{unmapped: true}

// maxResolveHops bounds a chain of references.
const maxResolveHops = 32

// extractPDF reads a PDF.
func extractPDF(data []byte, o *out) error {
	if !bytes.Contains(data[:min(len(data), SniffWindow)], []byte("%PDF-")) {
		return malformed(ReasonFormat)
	}
	d := &pdfDoc{
		data: data, o: o, objs: map[int]any{}, fonts: map[uintptr]*pdfFont{}, cmaps: map[*pdfStream]*toUnicode{},
		decoded: map[*pdfStream]decodedStream{}, encodings: map[uintptr]*[256]rune{}, cmapRoom: maxDocCMapBytes,
		annotSeen: map[stringID]bool{},
	}
	if err := d.index(); err != nil {
		return err
	}
	if d.encrypted {
		return &failure{status: StatusEncrypted, reason: ReasonFormat}
	}
	d.unpackObjectStreams()
	if o.stopped {
		return errStop
	}
	pages := d.pages()
	if o.stopped {
		return errStop
	}
	if len(pages) == 0 {
		return malformed(ReasonFormat)
	}
	for i, pg := range pages {
		if i >= o.lim.MaxPages {
			o.stop(ReasonPages)
			return errStop
		}
		if i > 0 {
			o.newline()
			o.write("\n")
		}
		if err := d.page(pg); err != nil {
			return err
		}
		if o.stopped {
			return errStop
		}
	}
	return nil
}

// indexLexer is a lexer over the file at p: the values it builds are kept
// by the index, so they stay held on the meter for the whole read.
func (d *pdfDoc) indexLexer(p int) *pdfLexer {
	return newLexer(d.data, p, d.o.meter)
}

// lexErr is why an index lex stops the read (nil while it may go on): a
// value the meter refused is a structure over a bound before any text is
// read (too_large, objects); the deadline stops it (errStop).
func lexErr(err error) error {
	switch {
	case errors.Is(err, errPDFValues):
		return &failure{status: StatusTooLarge, reason: ReasonObjects}
	case errors.Is(err, errStop):
		return errStop
	}
	return nil
}

// lexed charges the bytes one index lex spanned (from to l.p, whether the
// lex succeeded or not, r4 S-a): nil while the read may go on, else why it
// stops (the lexed-bytes budget is a structure over a bound before any
// text is read; the time bound stops the read).
func (d *pdfDoc) lexed(from int, l *pdfLexer) error {
	if d.o.copied(l.p - from) {
		return nil
	}
	if d.o.expired {
		return errStop
	}
	return &failure{status: StatusTooLarge, reason: ReasonBytes}
}

// addTrailer keeps a trailer (or a cross-reference stream's dictionary):
// /Encrypt is noted at once, and only the latest maxTrailers are kept.
func (d *pdfDoc) addTrailer(t pdfDict) {
	if _, ok := t["Encrypt"]; ok {
		d.encrypted = true
	}
	d.trailers = append(d.trailers, t)
	if len(d.trailers) >= 2*maxTrailers {
		d.trailers = append(d.trailers[:0], d.trailers[len(d.trailers)-maxTrailers:]...)
	}
}

// index scans data for objects and trailers. Every lex charges the bytes it
// spanned to the lexed-bytes budget (copied), and no byte is lexed as a
// trailer twice: a trailer's value moves the trailer search past its end
// (r4 N2: a trailer nested in another's string was lexed, and its copy
// kept, once per enclosing trailer). Each keyword search ("obj" and
// "trailer") is run once per keyword it finds and charged by the bytes it
// scanned, never run again from a position it already scanned past (r5
// SF1: the "obj" search was run again after every trailer, each time over
// everything up to the next object, and charged one unit).
func (d *pdfDoc) index() error {
	b := d.data
	pos := 0
	count := 0
	// The next "trailer" and "obj" keywords, each found once and searched
	// for again only after the scan passes it (-2: not searched yet, -1:
	// none left).
	nextTrailer, nextObj := -2, -2
	// trailerFloor is where the trailer search resumes: past the end of
	// the last trailer value lexed.
	trailerFloor := 0
	search := func(from int, kw string) (int, bool) {
		t := bytes.Index(b[from:], []byte(kw))
		scanned := len(b) - from
		if t >= 0 {
			scanned = t + len(kw)
		}
		if !d.o.scanned(scanned) {
			return 0, false
		}
		if t < 0 {
			return -1, true
		}
		return from + t, true
	}
	for pos < len(b) {
		if !d.o.tick() {
			return errStop
		}
		if from := max(pos, trailerFloor); nextTrailer != -1 && nextTrailer < from {
			t, ok := search(from, "trailer")
			if !ok {
				return errStop
			}
			nextTrailer = t
		}
		if nextObj != -1 && nextObj < pos {
			t, ok := search(pos, "obj")
			if !ok {
				return errStop
			}
			nextObj = t
		}
		if nextTrailer >= 0 && (nextObj < 0 || nextTrailer < nextObj) {
			at := nextTrailer + len("trailer")
			end, err := d.indexTrailer(at)
			if err != nil {
				return err
			}
			// Objects inside the trailer's value are still indexed (pos
			// moves past the keyword only); trailers inside it are not.
			trailerFloor = max(at, end)
			pos = at
			continue
		}
		if nextObj < 0 {
			break
		}
		next, err := d.indexObject(nextObj, &count)
		if err != nil {
			return err
		}
		pos = next
	}
	return nil
}

// indexTrailer lexes the trailer value at at and keeps it; it returns
// where the value ends.
func (d *pdfDoc) indexTrailer(at int) (int, error) {
	l := d.indexLexer(at)
	v, err := l.value()
	if stop := lexErr(err); stop != nil {
		return 0, stop
	}
	if stop := d.lexed(at, l); stop != nil {
		return 0, stop
	}
	if err == nil {
		if td, ok := v.(pdfDict); ok {
			d.addTrailer(td)
		}
	}
	return l.p, nil
}

// indexObject indexes the object whose "obj" keyword is at at (count is
// the objects indexed so far); it returns where the scan resumes.
func (d *pdfDoc) indexObject(at int, count *int) (int, error) {
	b := d.data
	pos := at + 3
	num, ok := objHeader(b, at)
	if !ok || (pos < len(b) && isPDFRegular(b[pos])) {
		return pos, nil
	}
	l := d.indexLexer(pos)
	v, err := l.value()
	if stop := lexErr(err); stop != nil {
		return 0, stop
	}
	if stop := d.lexed(pos, l); stop != nil {
		return 0, stop
	}
	if errors.Is(err, errPDFDepth) {
		return 0, malformed(ReasonDepth)
	}
	if err != nil {
		return pos, nil
	}
	if dict, ok := v.(pdfDict); ok {
		if s, end, ok := d.streamAfter(dict, l.p); ok {
			v = s
			l.p = end
			if typ, _ := dict["Type"].(pdfName); typ == "XRef" {
				d.addTrailer(dict)
			}
		}
	}
	*count++
	if *count > d.o.lim.MaxObjects {
		return 0, &failure{status: StatusTooLarge, reason: ReasonObjects}
	}
	if _, ok := d.objs[num]; !ok && !d.o.hold(costEntry) {
		return 0, errStop
	}
	d.objs[num] = v
	return max(pos, l.p), nil
}

// objHeader reads the "N G" before the "obj" at at.
func objHeader(b []byte, at int) (int, bool) {
	p := at - 1
	skip := func() {
		for p >= 0 && isPDFSpace(b[p]) {
			p--
		}
	}
	digits := func() (int, bool) {
		end := p + 1
		for p >= 0 && b[p] >= '0' && b[p] <= '9' && end-p <= 10 {
			p--
		}
		if p+1 == end {
			return 0, false
		}
		n, err := strconv.Atoi(string(b[p+1 : end]))
		return n, err == nil
	}
	if p < 0 || !isPDFSpace(b[p]) {
		return 0, false
	}
	skip()
	if _, ok := digits(); !ok {
		return 0, false
	}
	if p < 0 || !isPDFSpace(b[p]) {
		return 0, false
	}
	skip()
	num, ok := digits()
	if !ok || (p >= 0 && isPDFRegular(b[p])) {
		return 0, false
	}
	return num, true
}

// streamAfter reads the stream data following a dictionary that ends at p:
// by a direct /Length when "endstream" follows it, else up to the next
// "endstream".
func (d *pdfDoc) streamAfter(dict pdfDict, p int) (*pdfStream, int, bool) {
	b := d.data
	q := p
	for q < len(b) && isPDFSpace(b[q]) {
		q++
	}
	if !bytes.HasPrefix(b[q:], []byte("stream")) {
		return nil, 0, false
	}
	q += len("stream")
	if q < len(b) && b[q] == '\r' {
		q++
	}
	if q < len(b) && b[q] == '\n' {
		q++
	}
	if n, ok := dict["Length"].(float64); ok && n >= 0 && n <= float64(len(b)-q) {
		end := q + int(n)
		r := end
		for r < len(b) && isPDFSpace(b[r]) {
			r++
		}
		if bytes.HasPrefix(b[r:], []byte("endstream")) {
			return &pdfStream{dict: dict, raw: b[q:end]}, r + len("endstream"), true
		}
	}
	// The search for "endstream" walks up to the rest of the file: charged
	// as work by the bytes it scanned (the caller's lex charge covers the
	// stream's span once it moves past it).
	e := bytes.Index(b[q:], []byte("endstream"))
	if !d.o.scanned(max(e, 0)) {
		return &pdfStream{dict: dict}, len(b), true
	}
	if e < 0 {
		return &pdfStream{dict: dict, raw: b[q:]}, len(b), true
	}
	raw := b[q : q+e]
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	raw = bytes.TrimSuffix(raw, []byte("\r"))
	return &pdfStream{dict: dict, raw: raw}, q + e + len("endstream"), true
}

// unpackObjectStreams adds the objects of every object stream (an object
// already defined directly in the file keeps its definition), the streams
// taken in object-number order (r5 SF4: the order a map yields its keys is
// random, so which streams were unpacked before a bound stopped the read
// changed from one read of the same bytes to the next). The header's
// offsets may name one place many times: the value there is lexed once and
// shared (the same offset is the same object), every lex charges the bytes
// it spanned to the lexed-bytes budget, and the header walk is weighed by
// the bytes it read (r4 N1: 200000 pairs naming one offset each lexed, and
// kept, a fresh copy of the 60 MB string there).
func (d *pdfDoc) unpackObjectStreams() {
	var nums []int
	for num, v := range d.objs {
		if !d.o.tick() {
			return
		}
		if s, ok := v.(*pdfStream); ok {
			if t, _ := s.dict["Type"].(pdfName); t == "ObjStm" {
				nums = append(nums, num)
			}
		}
	}
	sort.Ints(nums)
	count := len(d.objs)
	for _, num := range nums {
		if !d.o.tick() {
			return
		}
		s := d.objs[num].(*pdfStream)
		data, err := d.stream(s)
		if err != nil {
			continue
		}
		n, _ := d.resolve(s.dict["N"]).(float64)
		first, _ := d.resolve(s.dict["First"]).(float64)
		if n <= 0 || first < 0 || int(first) > len(data) || n > float64(d.o.lim.MaxObjects) {
			continue
		}
		if !d.unpackObjectStream(data, int(n), int(first), &count) {
			return
		}
	}
}

// unpackObjectStream adds the objects of one decoded object stream of n
// objects whose first object is at first; false once the read stops.
func (d *pdfDoc) unpackObjectStream(data []byte, n, first int, count *int) bool {
	hl := newLexer(data[:first], 0, d.o.meter)
	hl.maxDepth = 2
	// The header's numbers are dropped pair by pair.
	defer hl.drop()
	// at is lexed once: its value, or nil when it did not lex.
	atOffset := map[int]any{}
	for k := 0; k < n; k++ {
		numV, err1 := hl.token()
		offV, err2 := hl.token()
		hl.drop()
		if !d.o.tick() {
			return false
		}
		num, ok1 := numV.(float64)
		off, ok2 := offV.(float64)
		if err1 != nil || err2 != nil || !ok1 || !ok2 {
			return true
		}
		if _, defined := d.objs[int(num)]; defined {
			continue
		}
		at := first + int(off)
		if off < 0 || at >= len(data) {
			continue
		}
		v, seen := atOffset[at]
		if !seen {
			if !d.o.hold(costEntry) {
				return false
			}
			l := newLexer(data, at, d.o.meter)
			var err error
			v, err = l.value()
			if !d.o.copied(l.p - at) {
				return false
			}
			if errors.Is(err, errPDFValues) {
				d.o.stop(ReasonObjects)
				return false
			}
			if err != nil {
				v = nil
			}
			atOffset[at] = v
		}
		if v == nil {
			continue
		}
		*count++
		if *count > d.o.lim.MaxObjects {
			d.o.stop(ReasonObjects)
			return false
		}
		if !d.o.hold(costEntry) {
			return false
		}
		d.objs[int(num)] = v
		if t, ok := v.(pdfDict); ok {
			if typ, _ := t["Type"].(pdfName); typ == "Catalog" {
				d.addTrailer(pdfDict{"Root": pdfRef{num: int(num)}})
			}
		}
	}
	return true
}

// resolve follows references (a missing object is nil).
func (d *pdfDoc) resolve(v any) any {
	for i := 0; i < maxResolveHops; i++ {
		r, ok := v.(pdfRef)
		if !ok {
			return v
		}
		v = d.objs[r.num]
	}
	return nil
}

// stream is a stream's decoded data (cached, a failed decode too: a stream
// many pages name that fails after inflating is inflated once), bounded.
func (d *pdfDoc) stream(s *pdfStream) ([]byte, error) {
	if c, ok := d.decoded[s]; ok {
		return c.b, c.err
	}
	b, err := d.decodeStream(s)
	if errors.Is(err, errInflateCap) {
		d.o.stop(ReasonBytes)
		return nil, errStop
	}
	if errors.Is(err, errStop) {
		return nil, err
	}
	// The decode is kept (its bytes were held by the filters) for every
	// other reference to the stream; the cache slot is held too.
	if !d.o.hold(costEntry) {
		return nil, errStop
	}
	d.decoded[s] = decodedStream{b: b, err: err}
	return b, err
}

// pageRef is one leaf page and its inherited resources.
type pageRef struct {
	dict pdfDict
	res  pdfDict
}

// pages is the page list: the catalog's page tree, else (no usable catalog)
// every /Type /Page object in object-number order.
func (d *pdfDoc) pages() []pageRef {
	var root pdfDict
	for i := len(d.trailers) - 1; i >= 0 && root == nil; i-- {
		root, _ = d.resolve(d.trailers[i]["Root"]).(pdfDict)
	}
	var out []pageRef
	if root != nil {
		seen := map[int]bool{}
		d.walkPages(root["Pages"], nil, 0, seen, &out)
	}
	if len(out) > 0 || d.o.stopped {
		return out
	}
	var nums []int
	for n, v := range d.objs {
		if !d.o.tick() {
			return nil
		}
		if pd, ok := v.(pdfDict); ok {
			if t, _ := pd["Type"].(pdfName); t == "Page" {
				nums = append(nums, n)
			}
		}
	}
	sort.Ints(nums)
	for _, n := range nums {
		if !d.o.tick() || !d.o.hold(costPage) {
			return nil
		}
		pd := d.objs[n].(pdfDict)
		res, _ := d.resolve(pd["Resources"]).(pdfDict)
		out = append(out, pageRef{dict: pd, res: res})
		if len(out) > d.o.lim.MaxPages {
			break
		}
	}
	return out
}

// walkPages collects the leaves under node (a reference or a dictionary).
// Every node visited ticks, before any bound is looked at (r5 nit: once
// past MaxPages the walk returned before ticking, so the rest of a Kids
// array of millions was walked unseen by the clock), and a Kids loop ends
// once the page bound is passed.
func (d *pdfDoc) walkPages(node any, res pdfDict, depth int, seen map[int]bool, out *[]pageRef) {
	if !d.o.tick() || depth > d.o.lim.MaxNesting || len(*out) > d.o.lim.MaxPages {
		return
	}
	if r, ok := node.(pdfRef); ok {
		if seen[r.num] {
			return
		}
		if !d.o.hold(costEntry) {
			return
		}
		seen[r.num] = true
	}
	n, ok := d.resolve(node).(pdfDict)
	if !ok {
		return
	}
	if r, ok := d.resolve(n["Resources"]).(pdfDict); ok {
		res = r
	}
	kids, hasKids := d.resolve(n["Kids"]).(pdfArray)
	if t, _ := n["Type"].(pdfName); t == "Page" || !hasKids {
		if d.o.hold(costPage) {
			*out = append(*out, pageRef{dict: n, res: res})
		}
		return
	}
	for _, k := range kids {
		if len(*out) > d.o.lim.MaxPages || d.o.stopped {
			return
		}
		d.walkPages(k, res, depth+1, seen, out)
	}
}

// pageStats is what one page's interpretation found.
type pageStats struct {
	glyphs, bad, images int
	// textImages counts images large enough to carry text a person would
	// read (textImage); paths counts path segments (outlined text is drawn
	// as thousands of them).
	textImages, paths int
	filterGap         bool
}

// outlinedPathOps is the path segments a page with no text must draw before
// the read says its text may be drawn as outlines (glyphs): a chart or a
// table's rules draw far fewer.
const outlinedPathOps = 1000

// textImage reports an image XObject large enough to carry text a person
// would read: at least 64 by 16 pixels (an icon, a bullet, a rule or a
// spacer is smaller). An image with no stated size counts.
func (d *pdfDoc) textImage(s *pdfStream) bool {
	w, okW := d.resolve(s.dict["Width"]).(float64)
	h, okH := d.resolve(s.dict["Height"]).(float64)
	if !okW || !okH {
		return true
	}
	return max(w, h) >= 64 && min(w, h) >= 16
}

// page reads one page's content and annotations. A page's /Contents array
// is interpreted stream by stream with one interpreter state carried across
// them (the specification splits a page's content only between tokens), so
// the streams are never concatenated into one buffer, and a stream the
// array names twice is interpreted once: one large stream named a thousand
// times costs its decoded size once, never a thousand times (B1).
//
// Every stream ticks before it is decoded (r5 B1: a hundred thousand
// distinct streams whose decode failed were tried with no tick between
// them), and the page's own lists (the streams, the seen marks) are held
// on the meter until the page is done.
func (d *pdfDoc) page(pg pageRef) error {
	var st pageStats
	var streams []*pdfStream
	var lists int64
	defer func() { d.o.release(lists) }()
	switch c := d.resolve(pg.dict["Contents"]).(type) {
	case *pdfStream:
		streams = []*pdfStream{c}
	case pdfArray:
		seen := map[*pdfStream]bool{}
		for _, x := range c {
			if !d.o.tick() {
				return errStop
			}
			s, ok := d.resolve(x).(*pdfStream)
			if !ok || seen[s] {
				continue
			}
			if !d.o.hold(costEntry + 8) {
				return errStop
			}
			lists += costEntry + 8
			seen[s] = true
			streams = append(streams, s)
		}
	}
	rs := newRunState()
	defer func() { d.o.release(rs.charged) }()
	for _, s := range streams {
		if !d.o.tick() {
			return errStop
		}
		b, err := d.stream(s)
		if err != nil {
			if errors.Is(err, errStop) {
				return err
			}
			if errors.Is(err, errPDFCrypt) {
				return &failure{status: StatusEncrypted, reason: ReasonFormat}
			}
			st.filterGap = true
			continue
		}
		if err := d.runState(b, pg.res, 0, map[*pdfStream]bool{}, &st, rs); err != nil {
			return err
		}
	}
	d.annotations(pg.dict)
	// The rules, top-down (r3 files S3: nothing a person or a vision model
	// would read on the page is left out of a "read"): a stream not
	// decoded; a page drawn from images alone, or with an image that may
	// carry text beside its text; text with no Unicode mapping; a page with
	// no text but the paths of outlined text.
	switch {
	case st.filterGap:
		d.o.note(ReasonFilter)
	case st.glyphs == 0 && st.images > 0, st.textImages > 0:
		d.o.note(ReasonImages)
	case st.bad > 0 && st.bad*20 > st.glyphs+st.bad:
		d.o.note(ReasonGlyphs)
	case st.glyphs == 0 && st.paths >= outlinedPathOps:
		d.o.note(ReasonGlyphs)
	}
	return nil
}

// maxPageAnnots bounds the annotations read on one page.
const maxPageAnnots = 4096

// annotations writes each annotation's contents and a form field's value.
// Every annotation ticks the time bound, weighted by its string's length; a
// long string already written for the document is not decoded again; the
// decode stops at the char room; and the loop ends once a bound stops the
// read (r4 N4: 4097 references to one 60 MB control-byte string on each of
// 2000 pages decoded it whole every time, never returning and holding a
// read slot).
func (d *pdfDoc) annotations(pg pdfDict) {
	annots, ok := d.resolve(pg["Annots"]).(pdfArray)
	if !ok {
		return
	}
	for i, a := range annots {
		if i >= maxPageAnnots || !d.o.tick() {
			return
		}
		ad, ok := d.resolve(a).(pdfDict)
		if !ok {
			continue
		}
		for _, k := range []string{"Contents", "V"} {
			s, ok := d.resolve(ad[k]).(pdfString)
			if !ok || len(s) == 0 {
				continue
			}
			if len(s) >= minAnnotSeen {
				id := stringID{p: &s[0], n: len(s)}
				if d.annotSeen[id] {
					continue
				}
				if !d.o.hold(costEntry) {
					return
				}
				d.annotSeen[id] = true
			}
			if !d.o.scanned(len(s)) {
				return
			}
			if text := pdfTextString(s, d.o.charsRoom(), d.o.meter); text != "" {
				d.o.newline()
				d.o.write(text)
			}
			if d.o.stopped {
				return
			}
		}
	}
}

// maxOperands bounds the operand stack of the content interpreter.
const maxOperands = 4096

// runState is the content interpreter's state: the operand stack, the
// font Tf selected and the last text matrix row. One page's content streams
// share one state. charged is what its operands hold on the document's
// meter, released when they are dropped.
type runState struct {
	ops     []any
	font    *pdfFont
	lastY   float64
	charged int64
}

func newRunState() *runState { return &runState{lastY: math.NaN()} }

// dropOperands clears the operand stack (the values are no longer
// reachable through it, r5 nit) and releases what they held.
func (d *pdfDoc) dropOperands(rs *runState, ops []any) []any {
	clear(ops)
	d.o.release(rs.charged)
	rs.charged = 0
	return ops[:0]
}

// run interprets one form XObject's content stream under res with a fresh
// state. Its operands are held on the document's one meter beside those of
// every enclosing frame, which stay live (and held) while it runs (r5 B2:
// each frame had a budget of its own, so 17 nested frames held 17 budgets),
// and are released when it returns.
func (d *pdfDoc) run(content []byte, res pdfDict, depth int, visiting map[*pdfStream]bool, st *pageStats) error {
	rs := newRunState()
	defer func() { d.o.release(rs.charged) }()
	return d.runState(content, res, depth, visiting, st, rs)
}

// runState interprets one content stream under res, carrying rs. Every
// token is charged to the document's meter (the lexer holds each operand
// and charges the bytes it walked), so a token of megabytes is weighed as
// such and an operand stack of millions of values is stopped by the meter's
// held bound, whatever the frame.
//
//nolint:gocyclo // one case per text operator of the content stream; splitting the interpreter would scatter its state.
func (d *pdfDoc) runState(content []byte, res pdfDict, depth int, visiting map[*pdfStream]bool, st *pageStats, rs *runState) error {
	l := newLexer(content, 0, d.o.meter)
	ops, font, lastY := rs.ops, rs.font, rs.lastY
	defer func() { rs.ops, rs.font, rs.lastY = ops, font, lastY }()
	for {
		v, err := l.token()
		// The operands lexed so far are the frame's: held until dropped.
		rs.charged += l.keep()
		if errors.Is(err, errPDFEOF) {
			return nil
		}
		if errors.Is(err, errPDFDepth) {
			return malformed(ReasonDepth)
		}
		if errors.Is(err, errPDFValues) || errors.Is(err, errStop) {
			return errStop
		}
		if err != nil {
			ops = d.dropOperands(rs, ops)
			continue
		}
		kw, isOp := v.(pdfKeyword)
		if !isOp {
			if len(ops) < maxOperands {
				ops = append(ops, v)
			}
			continue
		}
		switch kw {
		case "Tf":
			if len(ops) >= 2 {
				if n, ok := ops[len(ops)-2].(pdfName); ok {
					font = d.font(res, string(n))
				}
			}
		case "Tj":
			if len(ops) >= 1 {
				d.show(font, ops[len(ops)-1], st)
			}
		case "'":
			d.o.newline()
			if len(ops) >= 1 {
				d.show(font, ops[len(ops)-1], st)
			}
		case "\"":
			d.o.newline()
			if len(ops) >= 3 {
				d.show(font, ops[len(ops)-1], st)
			}
		case "TJ":
			if len(ops) >= 1 {
				if arr, ok := ops[len(ops)-1].(pdfArray); ok {
					for _, x := range arr {
						if !d.o.tick() {
							return errStop
						}
						switch e := x.(type) {
						case pdfString:
							d.show(font, e, st)
						case float64:
							if e < -180 {
								d.o.space()
							}
						}
					}
				}
			}
		case "Td", "TD":
			if len(ops) >= 2 {
				if ty, ok := ops[len(ops)-1].(float64); ok && ty != 0 {
					d.o.newline()
				} else {
					d.o.space()
				}
			}
		case "T*":
			d.o.newline()
		case "Tm":
			if len(ops) >= 6 {
				if y, ok := ops[len(ops)-1].(float64); ok {
					if !math.IsNaN(lastY) && y != lastY {
						d.o.newline()
					} else {
						d.o.space()
					}
					lastY = y
				}
			}
		case "ET":
			d.o.space()
		case "Do":
			if len(ops) >= 1 {
				if n, ok := ops[len(ops)-1].(pdfName); ok {
					if err := d.xobject(res, string(n), depth, visiting, st); err != nil {
						return err
					}
				}
			}
		case "BI":
			st.images++
			skipInlineImage(l)
		case "l", "c", "v", "y":
			st.paths++
		}
		ops = d.dropOperands(rs, ops)
		if d.o.stopped {
			return errStop
		}
	}
}

// show writes the text of one shown string. The decode is given the char
// room left, so a shown string never builds more text than the bound lets
// through (B2), and it ticks the time bound as it goes.
func (d *pdfDoc) show(font *pdfFont, v any, st *pageStats) {
	s, ok := v.(pdfString)
	if !ok {
		return
	}
	if font == nil {
		font = &pdfFont{}
	}
	text, bad := font.decode(s, d.o.charsRoom(), d.o.meter)
	st.bad += bad
	st.glyphs += utf8.RuneCountInString(text)
	d.o.write(text)
}

// font is the font res names, cached by its dictionary's identity (an
// inline font dictionary too: a Tf repeated a million times parses it
// once).
func (d *pdfDoc) font(res pdfDict, name string) *pdfFont {
	fonts, ok := d.resolve(res["Font"]).(pdfDict)
	if !ok {
		return nil
	}
	fd, ok := d.resolve(fonts[name]).(pdfDict)
	if !ok {
		return nil
	}
	key := reflect.ValueOf(fd).Pointer()
	if f, ok := d.fonts[key]; ok {
		return f
	}
	if len(d.fonts) >= maxDocFonts || !d.o.hold(costFont+costEntry) {
		// r4 N3: a font past the bound is not parsed or kept; its glyphs
		// have no mapping.
		return unmappedFont
	}
	f := &pdfFont{}
	sub, _ := d.resolve(fd["Subtype"]).(pdfName)
	if sub == "Type0" {
		f.twoByte = true
		enc, _ := d.resolve(fd["Encoding"]).(pdfName)
		switch {
		case bytes.Contains([]byte(enc), []byte("UCS2")) || bytes.Contains([]byte(enc), []byte("UTF16")):
			f.ucs2 = true
		default:
			f.identity = true
		}
	} else {
		f.simple = d.simpleEncoding(fd)
	}
	if tu, ok := d.resolve(fd["ToUnicode"]).(*pdfStream); ok {
		if cm, ok := d.cmaps[tu]; ok {
			f.cmap = cm
		} else if b, err := d.stream(tu); err == nil && d.o.hold(costEntry) {
			f.cmap = parseToUnicode(b, d.o.meter, &d.cmapRoom)
			d.cmaps[tu] = f.cmap
		}
	}
	d.fonts[key] = f
	return f
}

// xobject runs a form XObject, or counts an image.
func (d *pdfDoc) xobject(res pdfDict, name string, depth int, visiting map[*pdfStream]bool, st *pageStats) error {
	xs, ok := d.resolve(res["XObject"]).(pdfDict)
	if !ok {
		return nil
	}
	s, ok := d.resolve(xs[name]).(*pdfStream)
	if !ok {
		return nil
	}
	switch sub, _ := d.resolve(s.dict["Subtype"]).(pdfName); sub {
	case "Image":
		st.images++
		if d.textImage(s) {
			st.textImages++
		}
		return nil
	case "Form":
	default:
		return nil
	}
	if visiting[s] || depth+1 > d.o.lim.MaxNesting/4 {
		return nil
	}
	b, err := d.stream(s)
	if err != nil {
		if errors.Is(err, errStop) {
			return err
		}
		st.filterGap = true
		return nil
	}
	fres := res
	if r, ok := d.resolve(s.dict["Resources"]).(pdfDict); ok {
		fres = r
	}
	visiting[s] = true
	defer delete(visiting, s)
	return d.run(b, fres, depth+1, visiting, st)
}

// skipInlineImage moves l past an inline image's data (after "ID", up to a
// delimited "EI"). Each search is charged by the bytes it scanned (the
// lexer's next token charges the bytes l moved past again: work counted
// twice reads the clock sooner, never later).
func skipInlineImage(l *pdfLexer) {
	i := bytes.Index(l.b[l.p:], []byte("ID"))
	if i < 0 {
		l.p = len(l.b)
		return
	}
	p := l.p + i + 2
	for p < len(l.b) {
		j := bytes.Index(l.b[p:], []byte("EI"))
		if j < 0 || !l.m.scanned(j+2) {
			l.p = len(l.b)
			return
		}
		at := p + j
		before := at == 0 || isPDFSpace(l.b[at-1])
		after := at+2 >= len(l.b) || !isPDFRegular(l.b[at+2])
		if before && after {
			l.p = at + 2
			return
		}
		p = at + 2
	}
	l.p = len(l.b)
}
