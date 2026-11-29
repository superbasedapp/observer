package wire

import "bytes"

// utf8BOM is the byte order mark an event stream (or a JSON body) may start
// with. The WHATWG event-stream parser drops one at the start of the stream;
// the decoder drops it wherever it leads an event or a body, so the field
// behind it is read (review W1R-32: a leading BOM made the first event
// unframed and released unchecked).
var utf8BOM = []byte("\xEF\xBB\xBF")

// trimBOM drops a leading byte order mark.
func trimBOM(b []byte) []byte { return bytes.TrimPrefix(b, utf8BOM) }

// sseFramer splits a byte stream into server-sent events (the WHATWG
// event-stream format): an event ends at a blank line, a line ends at "\r\n",
// "\n" or a lone "\r", and a line starting with ":" is a comment. It keeps
// each event's exact upstream bytes, terminator included, so a guard that
// passes an event unchanged releases what the provider sent.
type sseFramer struct {
	buf  []byte // bytes of the event being read, not yet terminated
	from int    // start of buf's last unterminated line: where the next scan resumes
}

// rawEvent is one framed event: its exact bytes and its parsed fields.
type rawEvent struct {
	raw      []byte
	name     string
	data     []byte
	hasData  bool
	complete bool // terminated by a blank line (false only for the tail at Finish)
}

// feed appends chunk and returns every event it completes.
func (f *sseFramer) feed(chunk []byte) []rawEvent {
	f.buf = append(f.buf, chunk...)
	var out []rawEvent
	for {
		end, lineStart := eventEnd(f.buf, f.from)
		if end < 0 {
			f.from = lineStart
			return out
		}
		raw := append([]byte(nil), f.buf[:end]...)
		f.buf = append(f.buf[:0], f.buf[end:]...)
		f.from = 0
		ev := parseEvent(raw)
		ev.complete = true
		out = append(out, ev)
	}
}

// finish returns the unterminated tail as one last event, if any bytes
// remain. An upstream that ends without the blank line still has its bytes
// decoded (or counted as undecoded), never lost.
func (f *sseFramer) finish() []rawEvent {
	if len(f.buf) == 0 {
		return nil
	}
	raw := append([]byte(nil), f.buf...)
	f.buf, f.from = nil, 0
	return []rawEvent{parseEvent(raw)}
}

// pending reports how many bytes are buffered in an unterminated event.
func (f *sseFramer) pending() int { return len(f.buf) }

// eventEnd returns the index just past the blank line that ends the first
// event in b, or -1 and the start of b's last unterminated line. The scan
// starts at from, a line start already known not to end an event, so a long
// event fed in small chunks is scanned once. A line ends at "\r\n", "\n" or a
// lone "\r"; a "\r" that is the last byte read so far may be the first half
// of "\r\n", so the scan waits for the next byte (or Finish) before it ends
// the line. A blank line is a line terminator directly after another (or at
// the start of b, which ends an empty event made only of leading blank
// lines).
func eventEnd(b []byte, from int) (end, lineStart int) {
	lineStart = from
	for i := from; i < len(b); i++ {
		c := b[i]
		if c != '\n' && c != '\r' {
			continue
		}
		next := i + 1
		if c == '\r' {
			if next == len(b) {
				return -1, lineStart
			}
			if b[next] == '\n' {
				next++
			}
		}
		if i == lineStart {
			return next, 0
		}
		lineStart = next
		i = next - 1
	}
	return -1, lineStart
}

// sseLines splits an event's bytes into lines at "\r\n", "\n" and a lone
// "\r", terminators dropped.
func sseLines(raw []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '\n':
			out = append(out, raw[start:i])
			start = i + 1
		case '\r':
			out = append(out, raw[start:i])
			if i+1 < len(raw) && raw[i+1] == '\n' {
				i++
			}
			start = i + 1
		}
	}
	if start < len(raw) {
		out = append(out, raw[start:])
	}
	return out
}

// parseEvent reads the event and data fields of one event's bytes. Fields
// other than event and data (id, retry, comments) carry no content. A byte
// order mark leading the event is dropped before its first field is read.
func parseEvent(raw []byte) rawEvent {
	ev := rawEvent{raw: raw}
	var data [][]byte
	for _, line := range sseLines(trimBOM(raw)) {
		if len(line) == 0 || line[0] == ':' {
			continue
		}
		field, value := line, []byte(nil)
		if i := bytes.IndexByte(line, ':'); i >= 0 {
			field, value = line[:i], line[i+1:]
			if len(value) > 0 && value[0] == ' ' {
				value = value[1:]
			}
		}
		switch string(field) {
		case "event":
			ev.name = string(value)
		case "data":
			data = append(data, value)
			ev.hasData = true
		}
	}
	ev.data = bytes.Join(data, []byte("\n"))
	return ev
}
