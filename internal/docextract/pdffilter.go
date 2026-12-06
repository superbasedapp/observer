package docextract

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"errors"
	"io"
)

// pdffilter.go - the PDF stream filters a text stream uses: FlateDecode
// (with the PNG and TIFF-free predictors), LZWDecode, ASCIIHexDecode,
// ASCII85Decode and RunLengthDecode. Every decode draws from the document's
// meter: its output is bounded by what is left of MaxDecompressedBytes and
// held on the meter as it grows (before the buffer is allocated), and its
// steps are charged as work. An image filter (DCT, JPX, CCITT, JBIG2) is
// not text and is not decoded (errPDFFilter); a Crypt filter is
// encryption.

var (
	errPDFFilter = errors.New("docextract: pdf filter not decoded")
	errPDFCrypt  = errors.New("docextract: pdf crypt filter")
)

// maxFilterChain bounds the filters applied to one stream.
const maxFilterChain = 8

// decodeStream is a stream's decoded bytes. The output stays held on the
// meter (the stream cache keeps it for the read); every intermediate
// output is released once the next filter has read it, and everything is
// released when the decode fails.
func (d *pdfDoc) decodeStream(s *pdfStream) ([]byte, error) {
	filters, parms, err := d.filterChain(s.dict)
	if err != nil {
		return nil, err
	}
	data, held := s.raw, int64(0)
	for i, f := range filters {
		out, h, err := d.applyFilter(f, parms[i], data)
		// The previous filter's output has been read: dropped.
		d.o.release(held)
		if err != nil {
			return nil, err
		}
		data, held = out, h
	}
	return data, nil
}

// filterChain is a stream's filters and their parameters, aligned. An
// array of more than maxFilterChain filters is refused before any element
// is resolved, and a DecodeParms array is walked only as far as the
// filters it can apply to (r5 B1: both arrays were resolved whole, a
// million elements per stream, before the chain bound was checked). Every
// element walked is charged.
func (d *pdfDoc) filterChain(dict pdfDict) ([]pdfName, []pdfDict, error) {
	filters := make([]pdfName, 0, maxFilterChain)
	parms := make([]pdfDict, maxFilterChain)
	switch f := d.resolve(dict["Filter"]).(type) {
	case pdfName:
		filters = append(filters, f)
		parms[0], _ = d.resolve(dict["DecodeParms"]).(pdfDict)
	case pdfArray:
		if len(f) > maxFilterChain {
			return nil, nil, errPDFFilter
		}
		for _, x := range f {
			if !d.o.tick() {
				return nil, nil, errStop
			}
			if n, ok := d.resolve(x).(pdfName); ok {
				filters = append(filters, n)
			}
		}
		pa, _ := d.resolve(dict["DecodeParms"]).(pdfArray)
		for i := 0; i < len(filters) && i < len(pa); i++ {
			if !d.o.tick() {
				return nil, nil, errStop
			}
			parms[i], _ = d.resolve(pa[i]).(pdfDict)
		}
	}
	return filters, parms, nil
}

// applyFilter decodes one filter: its output, and what the output holds on
// the meter (the caller releases it once the output is dropped).
func (d *pdfDoc) applyFilter(f pdfName, p pdfDict, data []byte) ([]byte, int64, error) {
	b := newFilterBound(d.o.meter)
	var out []byte
	var err error
	switch f {
	case "FlateDecode", "Fl":
		out, err = inflatePDF(data, b)
	case "LZWDecode", "LZW":
		early := 1
		if v, ok := d.resolve(p["EarlyChange"]).(float64); ok {
			early = int(v)
		}
		out, err = lzwDecode(data, early != 0, b)
	case "ASCIIHexDecode", "AHx":
		out, err = asciiHex(data, b)
	case "ASCII85Decode", "A85":
		out, err = ascii85(data, b)
	case "RunLengthDecode", "RL":
		out, err = runLength(data, b)
	case "Crypt":
		return nil, 0, errPDFCrypt
	default:
		return nil, 0, errPDFFilter
	}
	if err == nil && (!d.o.inflate(int64(len(out))) || !d.o.scanned(len(data)+len(out))) {
		err = errStop
	}
	if err != nil {
		d.o.release(b.held)
		return nil, 0, err
	}
	if f == "FlateDecode" || f == "Fl" || f == "LZWDecode" || f == "LZW" {
		if pred := d.predictor(p); pred > 1 {
			// A new buffer (or none): the decode's own is dropped.
			pout, ph, err := d.unpredict(out, p, pred)
			d.o.release(b.held)
			return pout, ph, err
		}
	}
	return out, b.held, nil
}

// errInflateCap is a stream past the decompressed bound.
var errInflateCap = errors.New("docextract: inflated past the bound")

// filterChunk is the output a filter produces between two ticks.
const filterChunk = 64 * workUnit

// filterBound is one decode's draw on the document's meter: its output at
// most room bytes (what is left of MaxDecompressedBytes), the output
// buffer held on the meter before it grows (held), and a tick charged
// once per filterChunk steps (a step reads at most a few input bytes), so
// no filter loop runs unseen by the clock.
type filterBound struct {
	m     *meter
	room  int64
	held  int64
	steps int
}

// newFilterBound is a bound drawing from m.
func newFilterBound(m *meter) *filterBound { return &filterBound{m: m, room: m.room()} }

// fit makes room for k more bytes in out: errInflateCap past room, errStop
// when the meter will not hold the grown buffer or the clock stops it. The
// growth is held before it is allocated.
func (b *filterBound) fit(out []byte, k int) ([]byte, error) {
	n := len(out) + k
	if int64(n) > b.room {
		return out, errInflateCap
	}
	b.steps++
	if b.steps%filterChunk == 0 && !b.m.tickN(filterChunk/workUnit) {
		return out, errStop
	}
	if n <= cap(out) {
		return out, nil
	}
	c := int64(max(2*cap(out), n, 512))
	c = min(c, max(b.room, int64(n)))
	if !b.m.hold(c - b.held) {
		return out, errStop
	}
	b.held = c
	grown := make([]byte, len(out), c)
	copy(grown, out)
	return grown, nil
}

// inflater opens data as a zlib stream (a raw deflate one when the zlib
// header is missing).
func inflater(data []byte) io.ReadCloser {
	if zr, err := zlib.NewReader(bytes.NewReader(data)); err == nil {
		return zr
	}
	return flate.NewReader(bytes.NewReader(data))
}

// inflatePDF inflates a zlib stream. A truncated stream keeps what
// inflated. It inflates twice: once to count the output, through one small
// buffer (a stream past the bound is refused having allocated nothing),
// then into a buffer of exactly that size, held before it is allocated, so
// a stream costs its own size once, never the garbage of a growing buffer
// (r4 sweep). Every chunk of either pass is charged.
func inflatePDF(data []byte, b *filterBound) ([]byte, error) {
	r := inflater(data)
	chunk := make([]byte, filterChunk)
	var n int64
	for {
		k, err := r.Read(chunk)
		n += int64(k)
		if n > b.room {
			_ = r.Close()
			return nil, errInflateCap
		}
		if !b.m.scanned(k) {
			_ = r.Close()
			return nil, errStop
		}
		if err != nil {
			break
		}
	}
	_ = r.Close()
	if n == 0 {
		return nil, errPDFSyntax
	}
	out, err := b.fit(nil, int(n))
	if err != nil {
		return nil, err
	}
	out = out[:n]
	r = inflater(data)
	defer func() { _ = r.Close() }()
	got := 0
	for got < len(out) {
		k, err := r.Read(out[got:min(len(out), got+filterChunk)])
		got += k
		if !b.m.scanned(k) {
			return nil, errStop
		}
		if err != nil {
			break
		}
	}
	return out[:got], nil
}

// predictor is a stream's /Predictor (1, none, when absent).
func (d *pdfDoc) predictor(p pdfDict) int {
	if v, ok := d.resolve(p["Predictor"]).(float64); ok {
		return int(v)
	}
	return 1
}

// unpredict reverses a PNG predictor (pred >= 10); TIFF (2) is not
// decoded. It returns a new output and what it holds on the meter. Rows
// are reversed in place in the output, each against the one before it
// there: no buffer per row (r5).
func (d *pdfDoc) unpredict(data []byte, p pdfDict, pred int) ([]byte, int64, error) {
	if pred < 10 {
		return nil, 0, errPDFFilter
	}
	colors, bpc, cols := 1, 8, 1
	if v, ok := d.resolve(p["Colors"]).(float64); ok && v >= 1 && v <= 32 {
		colors = int(v)
	}
	if v, ok := d.resolve(p["BitsPerComponent"]).(float64); ok && v >= 1 && v <= 16 {
		bpc = int(v)
	}
	if v, ok := d.resolve(p["Columns"]).(float64); ok && v >= 1 && v <= 1<<20 {
		cols = int(v)
	}
	bpp := max(1, (colors*bpc+7)/8)
	rowLen := (colors*bpc*cols + 7) / 8
	if rowLen+1 > len(data) {
		// Not one whole row: nothing to reverse, and no row buffer is
		// allocated for a Columns the data cannot hold (S1: a declared row
		// of up to 64 MiB over a few bytes of data).
		return nil, 0, nil
	}
	rows := len(data) / (1 + rowLen)
	held := int64(rows*rowLen + rowLen)
	if !d.o.hold(held) {
		return nil, 0, errStop
	}
	zero := make([]byte, rowLen)
	out := make([]byte, 0, rows*rowLen)
	prev := zero
	for i := 0; i+1+rowLen <= len(data); i += 1 + rowLen {
		if !d.o.scanned(rowLen) {
			d.o.release(held)
			return nil, 0, errStop
		}
		ft := data[i]
		start := len(out)
		out = append(out, data[i+1:i+1+rowLen]...)
		row := out[start:]
		for j := range row {
			var a, c byte
			if j >= bpp {
				a = row[j-bpp]
				c = prev[j-bpp]
			}
			b := prev[j]
			switch ft {
			case 1:
				row[j] += a
			case 2:
				row[j] += b
			case 3:
				row[j] += byte((int(a) + int(b)) / 2)
			case 4:
				row[j] += paeth(a, b, c)
			}
		}
		prev = row
	}
	// The zero row is dropped.
	d.o.release(int64(rowLen))
	return out, held - int64(rowLen), nil
}

func paeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	pa, pb, pc := absInt(p-int(a)), absInt(p-int(b)), absInt(p-int(c))
	switch {
	case pa <= pb && pa <= pc:
		return a
	case pb <= pc:
		return b
	}
	return c
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// asciiHex decodes ASCIIHexDecode.
func asciiHex(data []byte, b *filterBound) ([]byte, error) {
	var out []byte
	hi, half := byte(0), false
	var err error
	for _, c := range data {
		if c == '>' {
			break
		}
		v, ok := hexVal(c)
		if !ok {
			if isPDFSpace(c) {
				continue
			}
			return nil, errPDFSyntax
		}
		if half {
			if out, err = b.fit(out, 1); err != nil {
				return nil, err
			}
			out = append(out, hi<<4|v)
		} else {
			hi = v
		}
		half = !half
	}
	if half {
		if out, err = b.fit(out, 1); err != nil {
			return nil, err
		}
		out = append(out, hi<<4)
	}
	return out, nil
}

// ascii85 decodes ASCII85Decode ("z" for four zeros, "~>" ends): each
// group is fitted before it is written (r4 sweep: "z" is four bytes per
// input byte, so the output was four times the inflated input before any
// bound saw it).
func ascii85(data []byte, b *filterBound) ([]byte, error) {
	data = bytes.TrimPrefix(bytes.TrimSpace(data), []byte("<~"))
	var out []byte
	var group [5]byte
	n := 0
	flush := func(k int) error {
		var err error
		if out, err = b.fit(out, k-1); err != nil {
			return err
		}
		var v uint32
		for i := 0; i < 5; i++ {
			c := byte('u')
			if i < k {
				c = group[i]
			}
			v = v*85 + uint32(c-'!')
		}
		w := [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
		out = append(out, w[:k-1]...)
		return nil
	}
	for i := 0; i < len(data); i++ {
		c := data[i]
		switch {
		case c == '~':
			if n > 1 {
				if err := flush(n); err != nil {
					return nil, err
				}
			}
			return out, nil
		case c == 'z' && n == 0:
			var err error
			if out, err = b.fit(out, 4); err != nil {
				return nil, err
			}
			out = append(out, 0, 0, 0, 0)
		case c >= '!' && c <= 'u':
			group[n] = c
			n++
			if n == 5 {
				if err := flush(5); err != nil {
					return nil, err
				}
				n = 0
			}
		case isPDFSpace(c):
		default:
			return nil, errPDFSyntax
		}
	}
	if n > 1 {
		if err := flush(n); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// runLength decodes RunLengthDecode.
func runLength(data []byte, b *filterBound) ([]byte, error) {
	var out []byte
	var err error
	for i := 0; i < len(data); {
		n := int(data[i])
		i++
		switch {
		case n == 128:
			return out, nil
		case n < 128:
			end := min(len(data), i+n+1)
			if out, err = b.fit(out, end-i); err != nil {
				return nil, err
			}
			out = append(out, data[i:end]...)
			i = end
		default:
			if i >= len(data) {
				return out, nil
			}
			if out, err = b.fit(out, 257-n); err != nil {
				return nil, err
			}
			for k := 0; k < 257-n; k++ {
				out = append(out, data[i])
			}
			i++
		}
	}
	return out, nil
}

// lzwEntryCost is what one LZW dictionary entry keeps beyond its bytes (a
// slice header).
const lzwEntryCost = 24

// lzwDecode decodes PDF LZW (MSB-first, 9 to 12 bit codes, 256 clear, 257
// end, early change by default). The dictionary's entries are held on the
// meter as they are added and released at a clear and at the end.
func lzwDecode(data []byte, early bool, b *filterBound) ([]byte, error) {
	var out []byte
	dict := make([][]byte, 258, 4096)
	for i := 0; i < 256; i++ {
		dict[i] = []byte{byte(i)}
	}
	var dictHeld int64
	defer func() { b.m.release(dictHeld) }()
	width := 9
	var bitBuf uint32
	bits := 0
	var prev []byte
	e := 0
	if early {
		e = 1
	}
	pos := 0
	for {
		for bits < width {
			if pos >= len(data) {
				return out, nil
			}
			bitBuf = bitBuf<<8 | uint32(data[pos])
			pos++
			bits += 8
		}
		code := int(bitBuf>>(bits-width)) & (1<<width - 1)
		bits -= width
		switch {
		case code == 256:
			clear(dict[258:])
			dict = dict[:258]
			b.m.release(dictHeld)
			dictHeld = 0
			width = 9
			prev = nil
			continue
		case code == 257:
			return out, nil
		}
		var entry []byte
		switch {
		case code < len(dict):
			entry = dict[code]
		case code == len(dict) && prev != nil:
			entry = append(append(make([]byte, 0, len(prev)+1), prev...), prev[0])
		default:
			return nil, errPDFSyntax
		}
		var err error
		if out, err = b.fit(out, len(entry)); err != nil {
			return nil, err
		}
		out = append(out, entry...)
		if prev != nil && len(dict) < 4096 {
			cost := int64(len(prev) + 1 + lzwEntryCost)
			if !b.m.hold(cost) {
				return nil, errStop
			}
			dictHeld += cost
			dict = append(dict, append(append(make([]byte, 0, len(prev)+1), prev...), entry[0]))
		}
		prev = entry
		if len(dict)+e >= 1<<width && width < 12 {
			width++
		}
	}
}
