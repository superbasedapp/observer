package timeline

import (
	"bytes"
	"strings"
)

// Timeline is one response's measured events, as offsets in nanoseconds from
// a caller-chosen origin (the driver uses the scheduled send time). A zero
// offset means "not seen".
type Timeline struct {
	FirstByte     int64   `json:"first_byte_ns"`
	FirstToken    int64   `json:"first_token_ns"`
	End           int64   `json:"end_ns"`
	ContentEvents int     `json:"content_events"`
	Heartbeats    int     `json:"heartbeats"`
	ContentBytes  int     `json:"content_bytes"`
	MaxGap        int64   `json:"max_gap_ns"`
	Gaps          []int64 `json:"-"`
	Usage         Usage   `json:"usage"`
	Done          bool    `json:"done"`
	StreamError   bool    `json:"stream_error"`
}

// Parser is an incremental SSE parser. Feed it bytes as they arrive with the
// arrival offset; an event is timed at the read that completed it.
type Parser struct {
	d       Dialect
	buf     []byte
	event   string
	data    strings.Builder
	hasData bool
	lastTok int64
	T       Timeline
	// KeepText makes the parser keep the content text the client saw
	// (the guard's leak test reads it from Text).
	KeepText bool
	Text     strings.Builder
}

// NewParser returns a parser for one streamed response.
func NewParser(d Dialect) *Parser { return &Parser{d: d} }

// Feed consumes bytes that arrived at offset at.
func (p *Parser) Feed(b []byte, at int64) {
	if len(b) == 0 {
		return
	}
	if p.T.FirstByte == 0 {
		p.T.FirstByte = at
	}
	p.buf = append(p.buf, b...)
	for {
		i := bytes.IndexByte(p.buf, '\n')
		if i < 0 {
			return
		}
		line := strings.TrimRight(string(p.buf[:i]), "\r")
		p.buf = p.buf[i+1:]
		p.line(line, at)
	}
}

func (p *Parser) line(line string, at int64) {
	switch {
	case line == "":
		p.dispatch(at)
	case strings.HasPrefix(line, ":"):
		// An SSE comment is a heartbeat by definition (keep-alive).
		p.T.Heartbeats++
	case strings.HasPrefix(line, "event:"):
		p.event = strings.TrimSpace(line[len("event:"):])
	case strings.HasPrefix(line, "data:"):
		if p.hasData {
			p.data.WriteByte('\n')
		}
		p.data.WriteString(strings.TrimPrefix(line[len("data:"):], " "))
		p.hasData = true
	}
}

func (p *Parser) dispatch(at int64) {
	if !p.hasData && p.event == "" {
		return
	}
	kind, text, u := ClassifyText(p.d, p.event, p.data.String())
	n := len(text)
	if p.KeepText {
		p.Text.WriteString(text)
	}
	p.event, p.hasData = "", false
	p.data.Reset()
	if u.Seen {
		if u.Input > 0 {
			p.T.Usage.Input = u.Input
		}
		if u.Output > 0 {
			p.T.Usage.Output = u.Output
		}
		p.T.Usage.Seen = true
	}
	switch kind {
	case KindContent:
		if p.T.FirstToken == 0 {
			p.T.FirstToken = at
		} else {
			g := at - p.lastTok
			p.T.Gaps = append(p.T.Gaps, g)
			if g > p.T.MaxGap {
				p.T.MaxGap = g
			}
		}
		p.lastTok = at
		p.T.ContentEvents++
		p.T.ContentBytes += n
	case KindHeartbeat:
		p.T.Heartbeats++
	case KindDone:
		p.T.Done = true
	case KindError:
		p.T.StreamError = true
	}
}

// Close marks the end of the body at offset at and flushes a final event
// that had no trailing blank line.
func (p *Parser) Close(at int64) Timeline {
	if len(p.buf) > 0 {
		p.line(strings.TrimRight(string(p.buf), "\r"), at)
		p.buf = nil
	}
	p.dispatch(at)
	p.T.End = at
	return p.T
}
