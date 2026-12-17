package secrecord

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Limits of the HTTP/1.x reader. A head larger than maxHead, or a count of
// headers or a line past these, is not read as HTTP: the flow is listed as one
// the recording cannot read.
const (
	maxHead         = 64 << 10
	maxHeaders      = 200
	excerptKeep     = 2048
	maxInterimSkips = 16
	maxStartLine    = 8 << 10
)

var (
	errNotHTTP   = errors.New("not HTTP/1.x")
	errH2        = errors.New("HTTP/2")
	errTLS       = errors.New("TLS")
	errBadFrame  = errors.New("a message HTTP/1.x does not allow")
	errHeadLarge = errors.New("a message head past the size the recording reads")
)

// header is one header line as it was on the wire.
type header struct{ name, value string }

// message is one request or one answer, as far as it has been read.
type message struct {
	first time.Time // first byte of the head
	done  time.Time // last byte of the message

	// request
	method, target, version string
	// answer
	status int
	reason string

	headers   []header
	bodyBytes int64
	excerpt   []byte
	chunked   bool
	complete  bool
	upgrade   string // "websocket", "h2c" or "" for an answer that switched protocol
}

func (m *message) header(name string) (string, bool) {
	for _, h := range m.headers {
		if strings.EqualFold(h.name, name) {
			return h.value, true
		}
	}
	return "", false
}

// parser states.
const (
	psHead = iota
	psFixed
	psChunkSize
	psChunkData
	psChunkEnd
	psTrailer
	psUntilClose
	psUpgraded
	psBroken
)

// msgParser reads a stream of HTTP/1.x requests or of answers.
type msgParser struct {
	resp   bool
	buf    []byte
	state  int
	cur    *message
	remain int64
	// method is asked for the method of the request an answer belongs to (HEAD
	// answers carry no body). nil for a request parser.
	method func() string
	// onHead fires when a head is complete, onDone when the message is. An
	// interim (1xx) answer fires neither.
	onHead  func(*message)
	onDone  func(*message)
	interim int
	// startOK says the first line of the message in hand was read as a start line.
	startOK bool
	// sawBytes is whether any byte at all has been fed.
	sawBytes bool
	err      error
}

// feed adds stream bytes and reads every message they complete. It returns
// false once the stream stopped being something this parser reads (the reason
// is in p.err); bytes after that are dropped.
func (p *msgParser) feed(data []byte, at time.Time) bool {
	if p.err != nil {
		return false
	}
	if len(data) == 0 {
		return true
	}
	if !p.sawBytes {
		p.sawBytes = true
		if !p.resp {
			if err := sniffClient(data); err != nil {
				p.err, p.state = err, psBroken
				return false
			}
		}
	}
	p.buf = append(p.buf, data...)
	for p.step(at) {
	}
	return p.err == nil
}

// sniffClient looks at the first bytes of a connection and says which
// protocols this package does not read: TLS (a handshake record) and HTTP/2
// with prior knowledge (the connection preface).
func sniffClient(b []byte) error {
	if len(b) >= 3 && b[0] == 0x16 && b[1] == 0x03 && b[2] <= 0x04 {
		return errTLS
	}
	if bytes.HasPrefix(b, []byte("PRI * HTTP/2.0")) {
		return errH2
	}
	return nil
}

// step makes one move; it returns false when it needs more bytes.
func (p *msgParser) step(at time.Time) bool {
	switch p.state {
	case psHead:
		return p.readHead(at)
	case psFixed:
		return p.readFixed(at)
	case psChunkSize:
		return p.readChunkSize(at)
	case psChunkData:
		return p.readChunkData(at)
	case psChunkEnd:
		return p.readChunkEnd(at)
	case psTrailer:
		return p.readTrailer(at)
	case psUntilClose:
		p.take(int64(len(p.buf)))
		return false
	case psUpgraded:
		p.buf = nil
		return false
	}
	return false
}

// readHead reads a start line and the header lines after it.
func (p *msgParser) readHead(at time.Time) bool {
	// An empty line (or several) before a request line is allowed.
	for !p.resp && len(p.buf) > 0 && (p.buf[0] == '\r' || p.buf[0] == '\n') {
		p.buf = p.buf[1:]
	}
	if len(p.buf) == 0 {
		return false
	}
	if !p.startOK {
		// Judge the first line as soon as it is whole, so a connection that is
		// not HTTP is named without waiting for a blank line that never comes.
		i := bytes.IndexByte(p.buf, '\n')
		if i < 0 {
			if len(p.buf) > maxStartLine {
				p.fail(errNotHTTP)
			}
			return false
		}
		if !p.parseStart(&message{}, strings.TrimSuffix(string(p.buf[:i]), "\r")) {
			p.fail(errNotHTTP)
			return false
		}
		p.startOK = true
	}
	end, adv := headEnd(p.buf)
	if end < 0 {
		if len(p.buf) > maxHead {
			p.fail(errHeadLarge)
		}
		return false
	}
	if end > maxHead {
		p.fail(errHeadLarge)
		return false
	}
	head := p.buf[:end]
	p.buf = p.buf[adv:]
	p.startOK = false
	m := &message{first: at}
	lines := splitLines(head)
	if len(lines) == 0 || !p.parseStart(m, lines[0]) {
		p.fail(errNotHTTP)
		return false
	}
	if len(lines)-1 > maxHeaders {
		p.fail(errBadFrame)
		return false
	}
	for _, l := range lines[1:] {
		if l == "" {
			continue
		}
		if l[0] == ' ' || l[0] == '\t' {
			// A folded continuation line: join it to the header before.
			if n := len(m.headers); n > 0 {
				m.headers[n-1].value += " " + strings.TrimSpace(l)
				continue
			}
			p.fail(errBadFrame)
			return false
		}
		name, value, ok := strings.Cut(l, ":")
		if !ok || !isToken(name) {
			p.fail(errBadFrame)
			return false
		}
		m.headers = append(m.headers, header{name: name, value: strings.TrimSpace(value)})
	}
	return p.afterHead(m, at)
}

// headEnd finds the blank line that ends a head: where the head text ends and
// where the body starts.
func headEnd(b []byte) (end, adv int) {
	for i := 0; i < len(b); i++ {
		if b[i] != '\n' {
			continue
		}
		if i+1 < len(b) && b[i+1] == '\n' {
			return i, i + 2
		}
		if i+2 < len(b) && b[i+1] == '\r' && b[i+2] == '\n' {
			return i, i + 3
		}
	}
	return -1, 0
}

func splitLines(head []byte) []string {
	var out []string
	for _, l := range strings.Split(string(head), "\n") {
		out = append(out, strings.TrimSuffix(l, "\r"))
	}
	return out
}

// parseStart reads "METHOD target HTTP/1.x" or "HTTP/1.x status reason".
func (p *msgParser) parseStart(m *message, line string) bool {
	if p.resp {
		ver, rest, ok := strings.Cut(line, " ")
		if !ok || !strings.HasPrefix(ver, "HTTP/1.") {
			return false
		}
		code, reason, _ := strings.Cut(rest, " ")
		n, err := strconv.Atoi(code)
		if err != nil || n < 100 || n > 599 {
			return false
		}
		m.version, m.status, m.reason = ver, n, reason
		return true
	}
	method, rest, ok := strings.Cut(line, " ")
	if !ok || method == "" || !isToken(method) {
		return false
	}
	target, ver, ok := strings.Cut(rest, " ")
	if !ok || target == "" || !strings.HasPrefix(ver, "HTTP/1.") {
		return false
	}
	m.method, m.target, m.version = method, target, ver
	return true
}

func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}

// afterHead decides how the body is framed.
func (p *msgParser) afterHead(m *message, at time.Time) bool {
	if p.resp && m.status >= 100 && m.status < 200 && m.status != 101 {
		p.interim++
		if p.interim > maxInterimSkips {
			p.fail(errBadFrame)
			return false
		}
		return true // an interim answer: the real one follows
	}
	p.interim = 0
	p.cur = m
	if p.onHead != nil {
		p.onHead(m)
	}
	te, hasTE := m.header("Transfer-Encoding")
	cl, hasCL := m.header("Content-Length")
	chunked := hasTE && strings.HasSuffix(strings.ToLower(strings.TrimSpace(te)), "chunked")
	m.chunked = chunked
	if p.resp {
		method := ""
		if p.method != nil {
			method = p.method()
		}
		switch {
		case m.status == 101:
			m.upgrade = upgradeOf(m)
			p.finish(at)
			p.state = psUpgraded
			return false
		case method == "CONNECT" && m.status/100 == 2:
			m.upgrade = "tunnel"
			p.finish(at)
			p.state = psUpgraded
			return false
		case method == "HEAD" || m.status == 204 || m.status == 304:
			p.finish(at)
			return true
		}
	}
	switch {
	case chunked:
		p.state = psChunkSize
	case hasCL:
		n, err := strconv.ParseInt(strings.TrimSpace(strings.SplitN(cl, ",", 2)[0]), 10, 64)
		if err != nil || n < 0 {
			p.fail(errBadFrame)
			return false
		}
		if n == 0 {
			p.finish(at)
			return true
		}
		p.remain, p.state = n, psFixed
	case p.resp:
		p.state = psUntilClose
	default:
		p.finish(at)
	}
	return true
}

// upgradeOf names the protocol an answer of 101 switched to.
func upgradeOf(m *message) string {
	v, _ := m.header("Upgrade")
	v = strings.ToLower(strings.TrimSpace(v))
	switch {
	case strings.HasPrefix(v, "websocket"):
		return "websocket"
	case strings.HasPrefix(v, "h2c"):
		return "h2c"
	case v == "":
		return "unknown"
	}
	return "other"
}

// take counts n body bytes (kept as an excerpt while the excerpt has room) and
// drops them from the buffer.
func (p *msgParser) take(n int64) {
	if n > int64(len(p.buf)) {
		n = int64(len(p.buf))
	}
	if p.cur != nil {
		p.cur.bodyBytes += n
		if room := excerptKeep - len(p.cur.excerpt); room > 0 {
			p.cur.excerpt = append(p.cur.excerpt, p.buf[:min(int(n), room)]...)
		}
	}
	p.buf = p.buf[n:]
	p.remain -= n
}

func (p *msgParser) readFixed(at time.Time) bool {
	if len(p.buf) == 0 {
		return false
	}
	p.take(min(p.remain, int64(len(p.buf))))
	if p.remain > 0 {
		return false
	}
	p.finish(at)
	return true
}

func (p *msgParser) readChunkSize(at time.Time) bool {
	i := bytes.IndexByte(p.buf, '\n')
	if i < 0 {
		if len(p.buf) > 1024 {
			p.fail(errBadFrame)
		}
		return false
	}
	line := strings.TrimSpace(string(p.buf[:i]))
	p.buf = p.buf[i+1:]
	if sc := strings.IndexByte(line, ';'); sc >= 0 {
		line = line[:sc]
	}
	n, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
	if err != nil || n < 0 {
		p.fail(errBadFrame)
		return false
	}
	if n == 0 {
		p.state = psTrailer
		return true
	}
	p.remain, p.state = n, psChunkData
	return true
}

func (p *msgParser) readChunkData(at time.Time) bool {
	if len(p.buf) == 0 {
		return false
	}
	p.take(min(p.remain, int64(len(p.buf))))
	if p.remain > 0 {
		return false
	}
	p.state = psChunkEnd
	return true
}

func (p *msgParser) readChunkEnd(at time.Time) bool {
	i := bytes.IndexByte(p.buf, '\n')
	if i < 0 {
		if len(p.buf) > 4 {
			p.fail(errBadFrame)
		}
		return false
	}
	if strings.TrimSpace(string(p.buf[:i])) != "" {
		p.fail(errBadFrame)
		return false
	}
	p.buf = p.buf[i+1:]
	p.state = psChunkSize
	return true
}

func (p *msgParser) readTrailer(at time.Time) bool {
	for {
		i := bytes.IndexByte(p.buf, '\n')
		if i < 0 {
			if len(p.buf) > maxHead {
				p.fail(errHeadLarge)
			}
			return false
		}
		line := strings.TrimSpace(string(p.buf[:i]))
		p.buf = p.buf[i+1:]
		if line == "" {
			p.finish(at)
			return true
		}
	}
}

// finish closes the message in hand.
func (p *msgParser) finish(at time.Time) {
	m := p.cur
	p.cur, p.state, p.remain = nil, psHead, 0
	if m == nil {
		return
	}
	m.complete, m.done = true, at
	if p.onDone != nil {
		p.onDone(m)
	}
}

func (p *msgParser) fail(err error) {
	p.err, p.state, p.buf = err, psBroken, nil
}

// eof says the sending side closed cleanly: an answer that runs to the close
// is now whole.
func (p *msgParser) eof(at time.Time) {
	if p.state == psUntilClose && p.cur != nil {
		p.finish(at)
	}
}

// open returns the message that is part way read, if any.
func (p *msgParser) open() *message { return p.cur }
