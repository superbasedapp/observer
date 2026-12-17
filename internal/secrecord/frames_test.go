package secrecord

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

// conn builds the frames of one TCP connection between a client and a server
// on loopback, the way the tap sees them (outgoing copies only, in send order).
type conn struct {
	t      *testing.T
	v6     bool
	cport  uint16
	sport  uint16
	cseq   uint32
	sseq   uint32
	frames [][]byte
	mss    int
}

func newConn(t *testing.T, cport, sport uint16) *conn {
	return &conn{t: t, cport: cport, sport: sport, cseq: 1000, sseq: 5000, mss: 1400}
}

func (c *conn) frame(toServer bool, flags uint8, payload []byte) []byte {
	var seq uint32
	var sp, dp uint16
	if toServer {
		seq, sp, dp = c.cseq, c.cport, c.sport
	} else {
		seq, sp, dp = c.sseq, c.sport, c.cport
	}
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:], sp)
	binary.BigEndian.PutUint16(tcp[2:], dp)
	binary.BigEndian.PutUint32(tcp[4:], seq)
	tcp[12] = 5 << 4
	tcp[13] = flags
	copy(tcp[20:], payload)
	var ip []byte
	eth := make([]byte, 14)
	if c.v6 {
		binary.BigEndian.PutUint16(eth[12:], etherIPv6)
		ip = make([]byte, 40)
		ip[0] = 6 << 4
		binary.BigEndian.PutUint16(ip[4:], uint16(len(tcp)))
		ip[6] = protoTCP
		ip[23], ip[39] = 1, 1 // ::1 to ::1
	} else {
		binary.BigEndian.PutUint16(eth[12:], etherIPv4)
		ip = make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(tcp)))
		ip[9] = protoTCP
		copy(ip[12:], []byte{127, 0, 0, 1})
		copy(ip[16:], []byte{127, 0, 0, 1})
	}
	out := append(append(append([]byte(nil), eth...), ip...), tcp...)
	step := uint32(len(payload))
	if flags&(FlagSYN|FlagFIN) != 0 {
		step++
	}
	if toServer {
		c.cseq += step
	} else {
		c.sseq += step
	}
	return out
}

func (c *conn) add(f []byte) { c.frames = append(c.frames, f) }

func (c *conn) open() *conn {
	c.add(c.frame(true, FlagSYN, nil))
	c.add(c.frame(false, FlagSYN|FlagACK, nil))
	c.add(c.frame(true, FlagACK, nil))
	return c
}

// send puts bytes into the stream in segments of at most mss.
func (c *conn) send(toServer bool, data string) *conn {
	b := []byte(data)
	for len(b) > 0 {
		n := min(len(b), c.mss)
		c.add(c.frame(toServer, FlagACK|FlagPSH, b[:n]))
		b = b[n:]
	}
	return c
}

func (c *conn) closeBoth() *conn {
	c.add(c.frame(true, FlagFIN|FlagACK, nil))
	c.add(c.frame(false, FlagFIN|FlagACK, nil))
	c.add(c.frame(true, FlagACK, nil))
	return c
}

// testRedact keeps a header value unless its name says credential.
var testRedact = Redactor{
	Header: func(n, v string) string {
		l := strings.ToLower(n)
		if strings.Contains(l, "auth") || strings.Contains(l, "cookie") {
			return "[REDACTED]"
		}
		return v
	},
	Text: func(s string) string { return strings.ReplaceAll(s, "sk-live-12345678901234567890", "[REDACTED]") },
}

// run feeds frames to a recorder and returns its exchanges and flow notes.
func run(t *testing.T, ports []uint16, conns ...*conn) ([]Exchange, []FlowNote, Counters) {
	t.Helper()
	r := NewRecorder(Config{Ports: ports, Redact: testRedact})
	var items []Item
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	for _, c := range conns {
		for _, f := range c.frames {
			at = at.Add(time.Millisecond)
			items = append(items, r.Frame(f, at)...)
		}
	}
	items = append(items, r.Close(at.Add(time.Second))...)
	var ex []Exchange
	var fl []FlowNote
	for _, it := range items {
		switch v := it.Data.(type) {
		case Exchange:
			ex = append(ex, v)
		case FlowNote:
			fl = append(fl, v)
		}
	}
	return ex, fl, r.Counters()
}

var (
	testNow  = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	testStep = time.Millisecond
)
