package secrecord

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The kinds of line the recorder hands back.
const (
	// KindExchange is one request and the answer it got.
	KindExchange = "exchange"
	// KindFlow is a connection the recording cannot read, or can only read
	// part of.
	KindFlow = "flow"
)

// The states of an exchange.
const (
	// StateComplete: the request and its answer were both read to the end.
	StateComplete = "complete"
	// StateNoAnswer: the request was read and the connection ended with no
	// answer.
	StateNoAnswer = "no_answer"
	// StateAnswerCut: the answer began and the connection ended before it was
	// whole.
	StateAnswerCut = "answer_cut"
	// StateRequestCut: the connection ended before the request was whole.
	StateRequestCut = "request_cut"
	// StateAnswerOnly: an answer with no request before it (the request's
	// bytes were not in the recording).
	StateAnswerOnly = "answer_only"
	// StateRecordingCut: the recording stopped reading this connection (a gap
	// in the bytes, or a connection it gave up) before the answer; nothing is
	// known about whether the app answered.
	StateRecordingCut = "recording_cut"
)

// The kinds of flow note. The first group is traffic the recording cannot
// read; the second says a flow lost bytes the recording needed.
const (
	FlowTLS       = "tls"       // an encrypted connection (HTTPS)
	FlowH2        = "h2"        // HTTP/2, with prior knowledge or after an upgrade
	FlowOther     = "other"     // a connection that is not HTTP/1.x
	FlowWebSocket = "websocket" // read up to the upgrade, not after it
	FlowTunnel    = "tunnel"    // a CONNECT tunnel
	FlowGap       = "gap"       // bytes of the stream never reached the recorder
	FlowMidstream = "midstream" // the recorder joined a connection part way
	FlowEvicted   = "evicted"   // the recorder gave a connection up to make room
)

// Unreadable reports whether a flow note says traffic the recording cannot
// read (as opposed to a flow that lost bytes).
func Unreadable(kind string) bool {
	switch kind {
	case FlowTLS, FlowH2, FlowOther, FlowTunnel, FlowWebSocket:
		return true
	}
	return false
}

// Redactor hides secrets before a line is written. The caller supplies the
// same rules the probe helper's log uses; a nil function hides everything it
// would have been asked about (fail closed).
type Redactor struct {
	// Header returns the stored form of one header value.
	Header func(name, value string) string
	// Text returns free text with secrets hidden.
	Text func(string) string
}

func (r Redactor) header(name, value string) string {
	if r.Header == nil {
		return "[REDACTED]"
	}
	return r.Header(name, value)
}

func (r Redactor) text(s string) string {
	if r.Text == nil {
		return ""
	}
	return r.Text(s)
}

// Config is what a Recorder needs.
type Config struct {
	// Ports are the TCP ports of the app under test; a segment to or from any
	// other port is dropped at once.
	Ports  []uint16
	Redact Redactor
	// MaxFlows is how many connections are followed at once (default 1024);
	// past it the quietest one is given up and counted.
	MaxFlows int
	// ExcerptChars is how much of a body is kept (default 1024).
	ExcerptChars int
	// MaxPending is how many requests of one connection may wait for an answer
	// at once (default 256). A connection past it is counted as a gap and not
	// read further, since answers could no longer be matched to requests.
	MaxPending int
}

// Header is one stored header.
type Header struct {
	N string `json:"n"`
	V string `json:"v"`
}

// Stored sizes of a header, so a hostile peer cannot make a line huge.
const (
	storedHeaders     = 48
	storedHeaderName  = 64
	storedHeaderValue = 512
	storedTarget      = 2048
)

// Request is the stored form of a request.
type Request struct {
	Method      string   `json:"method"`
	Target      string   `json:"target"`
	Path        string   `json:"path"`
	Version     string   `json:"version"`
	Headers     []Header `json:"headers"`
	BodyBytes   int64    `json:"body_bytes"`
	BodyExcerpt string   `json:"body_excerpt"`
	BodyNote    string   `json:"body_note,omitempty"`
	Chunked     bool     `json:"chunked,omitempty"`
}

// Answer is the stored form of an answer.
type Answer struct {
	Status      int      `json:"status"`
	Reason      string   `json:"reason"`
	Headers     []Header `json:"headers"`
	BodyBytes   int64    `json:"body_bytes"`
	BodyExcerpt string   `json:"body_excerpt"`
	BodyNote    string   `json:"body_note,omitempty"`
	Chunked     bool     `json:"chunked,omitempty"`
}

// Exchange is one line of kind "exchange".
type Exchange struct {
	Flow    string   `json:"flow"`
	N       int      `json:"n"`
	Client  string   `json:"client"`
	Server  string   `json:"server"`
	TS      string   `json:"ts"`
	MS      int64    `json:"ms"`
	State   string   `json:"state"`
	Req     *Request `json:"req,omitempty"`
	Resp    *Answer  `json:"resp,omitempty"`
	Upgrade string   `json:"upgrade,omitempty"`
}

// FlowNote is one line of kind "flow".
type FlowNote struct {
	Flow   string `json:"flow"`
	Client string `json:"client"`
	Server string `json:"server"`
	TS     string `json:"ts"`
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
}

// Item is one line the recorder wants written.
type Item struct {
	Kind string
	At   time.Time
	Data any
}

// Counters are what the recorder counted, whether or not it wrote a line.
type Counters struct {
	// Frames is every frame handed in; Segments the TCP segments of the target
	// ports that were followed.
	Frames, Segments int64
	// OtherPort counts TCP segments to or from a port that is not a target that
	// reached the recorder anyway (the tap's kernel filter drops other ports
	// first, so on a live recording this stays 0), NotTCP frames that are not TCP, Fragments IP fragments and Malformed
	// frames that could not be read.
	OtherPort, NotTCP, Fragments, Malformed int64
	Flows, Exchanges                        int64
	// Gaps counts holes in a byte stream, GapBytes the bytes in them.
	Gaps, GapBytes int64
	Midstream      int64
	Evicted        int64
	// Unreadable counts flow notes by kind, for the kinds Unreadable names.
	Unreadable map[string]int64
}

// Recorder turns frames into exchanges. It is not safe for concurrent use; one
// goroutine feeds it.
type Recorder struct {
	cfg   Config
	ports map[uint16]bool
	flows map[string]*flow
	seq   int
	c     Counters
	out   []Item
}

// NewRecorder builds a Recorder.
func NewRecorder(cfg Config) *Recorder {
	if cfg.MaxFlows <= 0 {
		cfg.MaxFlows = 1024
	}
	if cfg.ExcerptChars <= 0 {
		cfg.ExcerptChars = 1024
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = 256
	}
	r := &Recorder{cfg: cfg, ports: map[uint16]bool{}, flows: map[string]*flow{}}
	r.c.Unreadable = map[string]int64{}
	for _, p := range cfg.Ports {
		r.ports[p] = true
	}
	return r
}

// Counters returns what has been counted so far.
func (r *Recorder) Counters() Counters {
	c := r.c
	c.Unreadable = map[string]int64{}
	for k, v := range r.c.Unreadable {
		c.Unreadable[k] = v
	}
	return c
}

// flow is one TCP connection to a target port.
type flow struct {
	id             string
	client, server Endpoint
	started, last  time.Time

	c2s, s2c dirStream
	reqP     *msgParser
	respP    *msgParser
	pending  []*message
	n        int
	// overflow is set when a request arrived while MaxPending requests were
	// already waiting for an answer.
	overflow bool

	finC, finS bool
	dead       bool
}

func flowKey(a, b Endpoint) string {
	return a.IP + "|" + strconv.Itoa(int(a.Port)) + "|" + b.IP + "|" + strconv.Itoa(int(b.Port))
}

// Frame feeds one captured frame.
func (r *Recorder) Frame(b []byte, at time.Time) []Item {
	r.out = r.out[:0]
	r.c.Frames++
	seg, kind := DecodeFrame(b)
	switch kind {
	case FrameOther:
		r.c.NotTCP++
		return nil
	case FrameFragment:
		r.c.Fragments++
		return nil
	case FrameMalformed:
		r.c.Malformed++
		return nil
	}
	srcIn, dstIn := r.ports[seg.Src.Port], r.ports[seg.Dst.Port]
	if !srcIn && !dstIn {
		r.c.OtherPort++
		return nil
	}
	r.c.Segments++
	f, toServer := r.lookup(seg, at)
	if f == nil {
		return r.take()
	}
	f.last = at
	dir, parser := &f.c2s, f.reqP
	fin := &f.finC
	if !toServer {
		dir, parser, fin = &f.s2c, f.respP, &f.finS
	}
	if seg.Flags&FlagSYN != 0 {
		dir.syn(seg.Seq)
	}
	if len(seg.Payload) > 0 {
		out, lost, mid := dir.push(seg.Seq, seg.Payload)
		if mid {
			r.c.Midstream++
			r.note(f, at, FlowMidstream, "the recording joined this connection after it began")
		}
		if lost > 0 {
			r.c.Gaps++
			r.c.GapBytes += int64(lost)
			r.note(f, at, FlowGap, strconv.Itoa(lost)+" bytes of the stream did not reach the recorder")
			r.kill(f, at)
		}
		if !f.dead && len(out) > 0 {
			if !parser.feed(out, at) {
				r.parseFailed(f, at, parser.err)
			}
		}
		if f.overflow && !f.dead {
			r.c.Gaps++
			r.note(f, at, FlowGap, "more than "+strconv.Itoa(r.cfg.MaxPending)+" requests were waiting for an answer on this connection; the rest are not recorded")
			r.kill(f, at)
		}
	}
	if seg.Flags&FlagFIN != 0 {
		*fin = true
		if !f.dead {
			parser.eof(at)
		}
	}
	if seg.Flags&FlagRST != 0 || f.finC && f.finS {
		r.finish(f, at)
	}
	return r.take()
}

// lookup finds the flow a segment belongs to, or opens one. toServer says which
// way the segment travels. A segment that cannot start a flow (an ack or a reset
// for a flow already finished) returns nil.
func (r *Recorder) lookup(seg Segment, at time.Time) (*flow, bool) {
	if f := r.flows[flowKey(seg.Src, seg.Dst)]; f != nil {
		if seg.Flags&FlagSYN != 0 && seg.Flags&FlagACK == 0 && f.c2s.started && f.c2s.next != seg.Seq+1 {
			r.finish(f, at) // the same four numbers, a new connection
		} else {
			return f, true
		}
	}
	if f := r.flows[flowKey(seg.Dst, seg.Src)]; f != nil {
		return f, false
	}
	if seg.Flags&FlagRST != 0 || len(seg.Payload) == 0 && seg.Flags&FlagSYN == 0 {
		return nil, false // the tail of a connection that is already finished
	}
	toServer := r.ports[seg.Dst.Port]
	if seg.Flags&FlagSYN != 0 {
		toServer = seg.Flags&FlagACK == 0 // a SYN opens, a SYN/ACK is the server's answer
	}
	f := &flow{started: at, last: at}
	if toServer {
		f.client, f.server = seg.Src, seg.Dst
	} else {
		f.client, f.server = seg.Dst, seg.Src
	}
	r.seq++
	f.id = "f" + strconv.Itoa(r.seq)
	f.reqP = &msgParser{
		onHead: func(m *message) {
			if len(f.pending) >= r.cfg.MaxPending {
				f.overflow = true
				return
			}
			f.pending = append(f.pending, m)
		},
	}
	f.respP = &msgParser{
		resp:   true,
		method: func() string { return f.firstMethod() },
		onDone: func(m *message) { r.answered(f, m) },
	}
	if len(r.flows) >= r.cfg.MaxFlows {
		r.evict(at)
	}
	r.flows[flowKey(f.client, f.server)] = f
	r.c.Flows++
	return f, toServer
}

func (f *flow) firstMethod() string {
	if len(f.pending) > 0 {
		return f.pending[0].method
	}
	return ""
}

// evict gives up the quietest connection to make room.
func (r *Recorder) evict(at time.Time) {
	var oldest *flow
	for _, f := range r.flows {
		if oldest == nil || f.last.Before(oldest.last) {
			oldest = f
		}
	}
	if oldest == nil {
		return
	}
	r.c.Evicted++
	r.note(oldest, at, FlowEvicted, "too many connections at once; this one was given up")
	r.kill(oldest, at)
	r.finish(oldest, at)
}

func (r *Recorder) take() []Item {
	out := append([]Item(nil), r.out...)
	r.out = r.out[:0]
	return out
}

// note writes a flow note and counts it.
func (r *Recorder) note(f *flow, at time.Time, kind, reason string) {
	if Unreadable(kind) {
		r.c.Unreadable[kind]++
	}
	r.out = append(r.out, Item{Kind: KindFlow, At: at, Data: FlowNote{
		Flow: f.id, Client: f.client.String(), Server: f.server.String(),
		TS: at.UTC().Format(time.RFC3339Nano), Kind: kind, Reason: reason,
	}})
}

// parseFailed says why a flow stopped being read.
func (r *Recorder) parseFailed(f *flow, at time.Time, err error) {
	kind, reason := FlowOther, "the connection is not HTTP/1.x ("+err.Error()+")"
	switch {
	case errors.Is(err, errTLS):
		kind, reason = FlowTLS, "an encrypted connection (HTTPS); the recording cannot read it"
	case errors.Is(err, errH2):
		kind, reason = FlowH2, "HTTP/2; the recording cannot read it"
	}
	r.note(f, at, kind, reason)
	r.kill(f, at)
}

// kill stops reading a flow and writes out what it had. A message that was
// open is written as cut by the recording, not by the app.
func (r *Recorder) kill(f *flow, at time.Time) {
	if f.dead {
		return
	}
	r.flush(f, at, true)
	f.dead = true
}

// answered pairs a finished answer with the oldest request waiting for one.
func (r *Recorder) answered(f *flow, m *message) {
	var req *message
	if len(f.pending) > 0 {
		req, f.pending = f.pending[0], f.pending[1:]
	}
	state := StateComplete // an answer sent before the request body ended is still a whole answer
	if req == nil {
		state = StateAnswerOnly
	}
	r.emit(f, req, m, state)
	if m.upgrade != "" {
		kind := FlowWebSocket
		reason := "upgraded to a WebSocket; the frames after the upgrade are not read"
		switch m.upgrade {
		case "h2c":
			kind, reason = FlowH2, "upgraded to HTTP/2; the recording cannot read what follows"
		case "tunnel":
			kind, reason = FlowTunnel, "a CONNECT tunnel; the recording cannot read what goes through it"
		case "other", "unknown":
			kind, reason = FlowOther, "upgraded to another protocol; the recording cannot read what follows"
		}
		r.note(f, m.done, kind, reason)
		f.reqP.state, f.reqP.buf = psUpgraded, nil
	}
}

// flush writes the messages a flow still holds when it ends.
func (r *Recorder) flush(f *flow, at time.Time, recordingCut bool) {
	if f.respP != nil && !f.dead {
		if m := f.respP.open(); m != nil {
			var req *message
			if len(f.pending) > 0 {
				req, f.pending = f.pending[0], f.pending[1:]
			}
			m.done = at
			state := StateAnswerCut
			if recordingCut {
				state = StateRecordingCut
			}
			r.emit(f, req, m, state)
		}
	}
	for _, req := range f.pending {
		state := StateNoAnswer
		switch {
		case recordingCut:
			state = StateRecordingCut
		case !req.complete:
			state = StateRequestCut
		}
		r.emit(f, req, nil, state)
	}
	f.pending = nil
}

// finish ends a flow: what is still open is written, and the flow is dropped.
func (r *Recorder) finish(f *flow, at time.Time) {
	if !f.dead {
		if n := f.c2s.pending() + f.s2c.pending(); n > 0 {
			r.c.Gaps++
			r.c.GapBytes += int64(n)
			r.note(f, at, FlowGap, strconv.Itoa(n)+" bytes arrived out of order after a hole that never filled")
		}
		r.flush(f, at, false)
	}
	delete(r.flows, flowKey(f.client, f.server))
}

// Close ends every open flow and returns the lines that holds.
func (r *Recorder) Close(at time.Time) []Item {
	r.out = r.out[:0]
	for _, f := range r.flows {
		if !f.dead {
			f.respP.eof(at)
		}
		r.finish(f, at)
	}
	return r.take()
}

// emit builds the stored form of an exchange.
func (r *Recorder) emit(f *flow, req, ans *message, state string) {
	f.n++
	r.c.Exchanges++
	ex := Exchange{Flow: f.id, N: f.n, Client: f.client.String(), Server: f.server.String(), State: state}
	first := f.last
	switch {
	case req != nil:
		first = req.first
		ex.Req = r.storedRequest(req)
	case ans != nil:
		first = ans.first
	}
	ex.TS = first.UTC().Format(time.RFC3339Nano)
	if ans != nil {
		ex.Resp = r.storedAnswer(ans)
		ex.Upgrade = ans.upgrade
		if !ans.done.IsZero() && ans.done.After(first) {
			ex.MS = ans.done.Sub(first).Milliseconds()
		}
	}
	r.out = append(r.out, Item{Kind: KindExchange, At: first, Data: ex})
}

func (r *Recorder) storedRequest(m *message) *Request {
	rq := &Request{
		Method: capText(m.method, 24), Version: capText(m.version, 12), BodyBytes: m.bodyBytes, Chunked: m.chunked,
		Target: capText(r.cfg.Redact.text(m.target), storedTarget),
		Path:   capText(r.cfg.Redact.text(pathOf(m.target)), storedTarget),
	}
	rq.Headers = r.storedHeaders(m.headers)
	rq.BodyExcerpt, rq.BodyNote = r.storedBody(m)
	return rq
}

func (r *Recorder) storedAnswer(m *message) *Answer {
	a := &Answer{Status: m.status, Reason: capText(r.cfg.Redact.text(m.reason), 64), BodyBytes: m.bodyBytes, Chunked: m.chunked}
	a.Headers = r.storedHeaders(m.headers)
	a.BodyExcerpt, a.BodyNote = r.storedBody(m)
	return a
}

func (r *Recorder) storedHeaders(in []header) []Header {
	out := make([]Header, 0, min(len(in), storedHeaders))
	for _, h := range in {
		if len(out) == storedHeaders {
			break
		}
		out = append(out, Header{N: capText(h.name, storedHeaderName), V: capText(r.cfg.Redact.header(h.name, h.value), storedHeaderValue)})
	}
	return out
}

// storedBody is the redacted excerpt of a body, or a note on why there is none.
func (r *Recorder) storedBody(m *message) (excerpt, note string) {
	if len(m.excerpt) == 0 {
		return "", ""
	}
	if _, enc := m.header("Content-Encoding"); enc {
		return "", "compressed; no excerpt kept"
	}
	if !textual(m.excerpt) {
		return "", "binary; no excerpt kept"
	}
	// The excerpt is cut at a fixed size, so a JSON string can end inside it with
	// its closing quote, and the name it belongs to, lost: the redactor cannot
	// tell what it was, so it is hidden here, before the redactor reads it.
	return capText(r.cfg.Redact.text(hideOpenJSONString(string(m.excerpt))), r.cfg.ExcerptChars), ""
}

// hideOpenJSONString hides the JSON string a JSON-looking text ends inside, from
// its opening quote to the end of the text. A text that is not JSON (it does not
// open with { or [), or whose last string is closed, is returned as it is.
func hideOpenJSONString(s string) string {
	t := strings.TrimLeft(s, " \t\r\n")
	if t == "" || t[0] != '{' && t[0] != '[' {
		return s
	}
	open := -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if open >= 0 {
				i++
			}
		case '"':
			if open < 0 {
				open = i
			} else {
				open = -1
			}
		}
	}
	if open < 0 {
		return s
	}
	return s[:open] + `"[REDACTED]"`
}

// textual reports whether bytes read as text: no NUL, and valid UTF-8 apart
// from a character cut at the end.
func textual(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	for i := 0; i < utf8.UTFMax && !utf8.Valid(b); i++ {
		if len(b) == 0 {
			return false
		}
		b = b[:len(b)-1]
	}
	return utf8.Valid(b)
}

// capText cuts s to at most n characters (not bytes), at a character boundary.
func capText(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i := 0
	for j := range s {
		if i == n {
			return s[:j]
		}
		i++
	}
	return s
}

// pathOf is the path and query a request target stands for: an absolute-URI
// target loses its scheme and authority, anything else is kept as sent.
func pathOf(target string) string {
	low := strings.ToLower(target)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		rest := target[strings.Index(target, "://")+3:]
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			rest = rest[i:]
			if rest[0] != '/' {
				rest = "/" + rest
			}
			if i := strings.IndexByte(rest, '#'); i >= 0 {
				rest = rest[:i]
			}
			return rest
		}
		return "/"
	}
	return target
}
