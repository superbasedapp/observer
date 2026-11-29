package wire

import (
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

// TextFeed decodes a response body, chunk by chunk, into the text a marker
// scanner should see. It is the decoded-text half of a marker scan: a marker
// split across two SSE delta events, or hidden behind a JSON escape, is
// whole in the text it emits.
//
// It emits text on keyed runs. Consecutive fragments on one key are
// contiguous text (a part's deltas, one JSON string), so a scanner keeps a
// carry per key; end=true closes the run and its carry. A fragment emitted
// with its own one-shot key (a snapshot, a tool name, an undecoded event's
// text) is whole.
type TextFeed struct {
	format Format
	sniff  []byte
	dec    *Decoder
	str    stringScanner
	oneOff int
	off    bool
	// undecodedKeys are the undecoded-event paths given a run of their own,
	// at most MaxUndecodedRuns.
	undecodedKeys map[string]bool
}

// MaxUndecodedRuns bounds how many distinct (event name, path) runs a feed
// (or a guard) keeps for undecoded events. Past it a new path's text is
// emitted whole on a one-shot key, as every undecoded event's text was
// before: a hostile upstream cannot grow the scanner's carry map without
// end.
const MaxUndecodedRuns = 256

// MaxTextFeedPending bounds the bytes a TextFeed holds in one unterminated
// SSE event. Past it the feed stops decoding (Off reports it) and a caller
// relies on its raw byte scan alone: a scan must not let a hostile upstream
// grow the gateway's memory without end.
const MaxTextFeedPending = 4 << 20

// Off reports whether the feed stopped decoding (an SSE event longer than
// MaxTextFeedPending).
func (t *TextFeed) Off() bool { return t.off }

// NewTextFeed returns a feed for a body of format f. With FormatUnknown the
// format is sniffed from the first non-space byte (SniffFormat).
func NewTextFeed(f Format) *TextFeed {
	t := &TextFeed{format: f}
	if f == FormatSSE {
		t.dec = NewDecoder(FormatSSE)
	}
	return t
}

// Feed decodes the next chunk and emits its text.
func (t *TextFeed) Feed(chunk []byte, emit func(key, text string, end bool)) {
	if t.off {
		return
	}
	if t.format == FormatUnknown {
		t.sniff = append(t.sniff, chunk...)
		f, ok := SniffFormat(t.sniff)
		if !ok {
			if len(t.sniff) > MaxTextFeedPending {
				t.off, t.sniff = true, nil
			}
			return
		}
		t.format = f
		if f == FormatSSE {
			t.dec = NewDecoder(FormatSSE)
		}
		chunk, t.sniff = t.sniff, nil
	}
	switch t.format {
	case FormatSSE:
		for _, ev := range t.dec.Feed(chunk) {
			t.emitEvent(ev, emit)
		}
		if t.dec.Pending() > MaxTextFeedPending {
			t.off, t.dec = true, nil
		}
	case FormatJSON:
		t.str.feed(chunk, func(frag []byte, end bool) { emit("json", string(frag), end) })
	}
}

// emitEvent emits one decoded SSE event's text.
func (t *TextFeed) emitEvent(ev Event, emit func(key, text string, end bool)) {
	switch ev.Class {
	case ClassUndecoded:
		emit(t.once(), string(Text(ev.Data)), true)
		// Each string value also continues its path's run, so a marker an
		// upstream splits across two undecoded events ("NIGHT" then "JAR"
		// at one path) is whole in the run (review W1R-32).
		for _, l := range Leaves(ev.Data) {
			key := "undecoded:" + ev.Name + ":" + l.Path
			if !t.undecodedRun(key) {
				continue
			}
			emit(key, l.Value, false)
		}
	case ClassContent:
		for _, d := range ev.Deltas {
			if d.Name != "" {
				emit(t.once(), d.Name, true)
			}
			if d.Snapshot {
				emit(t.once(), d.Text, true)
				continue
			}
			key := fmt.Sprintf("part:%d:%d:%s", d.Ref.Choice, d.Ref.Index, d.Ref.Type)
			emit(key, d.Text, d.Done)
		}
	}
}

// undecodedRun reports whether key has (or may now get) a run of its own.
func (t *TextFeed) undecodedRun(key string) bool {
	if t.undecodedKeys == nil {
		t.undecodedKeys = map[string]bool{}
	}
	if t.undecodedKeys[key] {
		return true
	}
	if len(t.undecodedKeys) >= MaxUndecodedRuns {
		return false
	}
	t.undecodedKeys[key] = true
	return true
}

// once returns a fresh one-shot key.
func (t *TextFeed) once() string {
	t.oneOff++
	return fmt.Sprintf("once:%d", t.oneOff)
}

// stringScanner extracts the decoded text of every JSON string (keys and
// values) from a JSON text fed in chunks, escapes resolved, without
// validating the rest. A string split over two chunks is emitted in two
// fragments on one run; end=true marks its closing quote.
type stringScanner struct {
	in     bool
	esc    bool
	hex    []byte // pending \u digits
	hiSurr rune   // a pending high surrogate
}

func (s *stringScanner) feed(chunk []byte, emit func(frag []byte, end bool)) {
	var frag []byte
	flush := func(end bool) {
		if len(frag) > 0 || end {
			emit(frag, end)
		}
		frag = nil
	}
	for _, c := range chunk {
		if !s.in {
			if c == '"' {
				s.in = true
			}
			continue
		}
		switch {
		case s.hex != nil:
			s.hex = append(s.hex, c)
			if len(s.hex) < 4 {
				continue
			}
			r := rune(hexVal(s.hex))
			s.hex = nil
			frag = s.appendRune(frag, r)
		case s.esc:
			s.esc = false
			switch c {
			case 'u':
				s.hex = make([]byte, 0, 4)
			case 'n':
				frag = s.appendRune(frag, '\n')
			case 't':
				frag = s.appendRune(frag, '\t')
			case 'r':
				frag = s.appendRune(frag, '\r')
			case 'b':
				frag = s.appendRune(frag, '\b')
			case 'f':
				frag = s.appendRune(frag, '\f')
			default: // '"', '\\', '/', and anything else verbatim
				frag = s.appendRune(frag, rune(c))
			}
		case c == '\\':
			s.esc = true
		case c == '"':
			frag = s.flushSurrogate(frag)
			s.in = false
			flush(true)
		default:
			frag = s.flushSurrogate(frag)
			frag = append(frag, c)
		}
	}
	flush(false)
}

// appendRune appends r, pairing UTF-16 surrogates.
func (s *stringScanner) appendRune(frag []byte, r rune) []byte {
	if s.hiSurr != 0 {
		hi := s.hiSurr
		s.hiSurr = 0
		if utf16.IsSurrogate(r) && r >= 0xDC00 {
			return utf8.AppendRune(frag, utf16.DecodeRune(hi, r))
		}
		frag = utf8.AppendRune(frag, utf8.RuneError)
	}
	if utf16.IsSurrogate(r) && r < 0xDC00 {
		s.hiSurr = r
		return frag
	}
	return utf8.AppendRune(frag, r)
}

// flushSurrogate writes a dangling high surrogate as U+FFFD.
func (s *stringScanner) flushSurrogate(frag []byte) []byte {
	if s.hiSurr != 0 {
		s.hiSurr = 0
		frag = utf8.AppendRune(frag, utf8.RuneError)
	}
	return frag
}

// hexVal reads four hex digits; a non-hex digit reads as 0.
func hexVal(h []byte) int {
	v := 0
	for _, c := range h {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= int(c - '0')
		case c >= 'a' && c <= 'f':
			v |= int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= int(c-'A') + 10
		}
	}
	return v
}
