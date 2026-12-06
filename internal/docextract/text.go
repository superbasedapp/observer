package docextract

import (
	"bytes"
	"unicode/utf16"
	"unicode/utf8"
)

// text.go - plain-text kinds (text, Markdown, CSV, TSV, JSON, XML, YAML,
// source code): the bytes are the text. A UTF-8 byte order mark is dropped,
// a UTF-16 one decodes the rest as UTF-16. Anything that is not valid UTF-8,
// or that carries a NUL, is not text (a binary file under a text type).

// extractText reads data as plain text. The whole file is checked to be
// text, but only what the char bound lets through is ever built (r4 sweep:
// 32 MB of UTF-16 was decoded into a unit slice, a rune slice and a string
// before 1 MiB of it was kept).
func extractText(data []byte, o *out) error {
	s, held, ok := decodeTextBytesUpTo(data, o.charsRoom()+utf8.UTFMax, o.meter)
	defer o.release(held)
	if !ok {
		if o.stopped {
			return errStop
		}
		return &failure{status: StatusMalformed, reason: ReasonNotText}
	}
	o.write(s)
	return nil
}

// decodeTextBytes is data as UTF-8 text: BOM-aware, ok=false when it is not
// valid text. The text is held on m (the caller releases held when it drops
// it).
func decodeTextBytes(data []byte, m *meter) (s string, held int64, ok bool) {
	return decodeTextBytesUpTo(data, -1, m)
}

// decodeTextBytesUpTo is decodeTextBytes keeping at most limit bytes of the
// text (cut on a rune boundary; limit < 0: all of it). Validity is a
// property of the whole input either way: the walk is charged as work, and
// the text built is held on m before it is allocated (ok=false, held 0,
// when m stopped the read).
func decodeTextBytesUpTo(data []byte, limit int, m *meter) (string, int64, bool) {
	switch {
	case bytes.HasPrefix(data, []byte("\xEF\xBB\xBF")):
		data = data[3:]
	case bytes.HasPrefix(data, []byte("\xFF\xFE")), bytes.HasPrefix(data, []byte("\xFE\xFF")):
		return decodeUTF16(data, limit, m)
	}
	if !m.scanned(len(data)) || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return "", 0, false
	}
	if limit >= 0 && len(data) > limit {
		cut := limit
		for cut > 0 && !utf8.RuneStart(data[cut]) {
			cut--
		}
		data = data[:cut]
	}
	if !m.hold(int64(len(data))) {
		return "", 0, false
	}
	return string(data), int64(len(data)), true
}

// decodeUTF16 decodes BOM-led UTF-16, keeping at most limit bytes of text
// (limit < 0: all); an odd length, an unpaired surrogate or a NUL anywhere
// is not text. It walks the units once, building the UTF-8 directly into
// a buffer held on m before it is allocated, and charges the walk.
func decodeUTF16(data []byte, limit int, m *meter) (string, int64, bool) {
	le := data[0] == 0xFF
	data = data[2:]
	if len(data)%2 != 0 {
		return "", 0, false
	}
	unit := func(i int) rune {
		if le {
			return rune(uint16(data[2*i]) | uint16(data[2*i+1])<<8)
		}
		return rune(uint16(data[2*i])<<8 | uint16(data[2*i+1]))
	}
	n := len(data) / 2
	size := n * 3
	if limit >= 0 {
		size = min(size, limit)
	}
	// The buffer and the string made of it.
	held := 2 * int64(size)
	if !m.hold(held) {
		return "", 0, false
	}
	fail := func() (string, int64, bool) {
		m.release(held)
		return "", 0, false
	}
	out := make([]byte, 0, size)
	for i := 0; i < n; i++ {
		if i%workUnit == 0 && !m.scanned(2*workUnit) {
			return fail()
		}
		r := unit(i)
		switch {
		case r == 0:
			return fail()
		case utf16.IsSurrogate(r):
			if i+1 >= n {
				return fail()
			}
			r = utf16.DecodeRune(r, unit(i+1))
			if r == utf8.RuneError {
				return fail()
			}
			i++
		}
		if limit < 0 || len(out)+utf8.RuneLen(r) <= limit {
			out = utf8.AppendRune(out, r)
		}
	}
	return string(out), held, true
}
