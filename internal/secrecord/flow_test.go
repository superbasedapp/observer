package secrecord

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const target = uint16(8080)

func get(path string) string {
	return "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nAuthorization: Bearer abcdefghijklmnopqrstuvwx\r\nAccept: */*\r\n\r\n"
}

func ok(body string) string {
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nSet-Cookie: sid=abc; Path=/\r\n\r\n%s", len(body), body)
}

// TestDecodeFrameFields checks the address, port and sequence fields over both
// IP versions.
func TestDecodeFrameFields(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		c := newConn(t, 40001, target)
		c.v6 = v6
		f := c.frame(true, FlagACK|FlagPSH, []byte("hello"))
		seg, kind := DecodeFrame(f)
		if kind != FrameTCP {
			t.Fatalf("v6=%v kind %v", v6, kind)
		}
		wantIP := "127.0.0.1"
		if v6 {
			wantIP = "::1"
		}
		if seg.Src.IP != wantIP || seg.Dst.IP != wantIP || seg.Src.Port != 40001 || seg.Dst.Port != target || string(seg.Payload) != "hello" || seg.Seq != 1000 {
			t.Fatalf("v6=%v decoded %+v", v6, seg)
		}
	}
	for name, f := range map[string][]byte{"short": {1, 2, 3}, "arp": append(make([]byte, 12), 0x08, 0x06, 0, 0)} {
		if _, kind := DecodeFrame(f); kind == FrameTCP {
			t.Errorf("%s decoded as TCP", name)
		}
	}
}

// TestRecordedCases is the table of byte streams the recording has to read:
// each row is a conversation and the exchanges it must come out as.
func TestRecordedCases(t *testing.T) {
	big := strings.Repeat("0123456789abcdef", 12_000) // 192 KB
	rows := []struct {
		name string
		conn func(*conn)
		want []string // method path status
		note string   // flow note kind expected ("" none)
	}{
		{"one request", func(c *conn) {
			c.open().send(true, get("/")).send(false, ok("hi")).closeBoth()
		}, []string{"GET / 200"}, ""},
		{"keep-alive three", func(c *conn) {
			c.open().send(true, get("/a")).send(false, ok("a")).send(true, get("/b")).send(false, ok("b")).send(true, get("/c")).send(false, ok("c")).closeBoth()
		}, []string{"GET /a 200", "GET /b 200", "GET /c 200"}, ""},
		{"pipelined", func(c *conn) {
			c.open().send(true, get("/a")+get("/b")).send(false, ok("a")+ok("b")).closeBoth()
		}, []string{"GET /a 200", "GET /b 200"}, ""},
		{"absolute-URI request line", func(c *conn) {
			c.open().send(true, "GET http://127.0.0.1:8080/abs?x=1 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n").send(false, ok("x")).closeBoth()
		}, []string{"GET /abs?x=1 200"}, ""},
		{"redirect", func(c *conn) {
			c.open().send(true, get("/old")).send(false, "HTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n").
				send(true, get("/new")).send(false, ok("new")).closeBoth()
		}, []string{"GET /old 302", "GET /new 200"}, ""},
		{"chunked request and answer", func(c *conn) {
			c.open().send(true, "POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nTrailer: x\r\n\r\n").
				send(false, "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n").closeBoth()
		}, []string{"POST /up 201"}, ""},
		{"large body both ways", func(c *conn) {
			c.open().send(true, fmt.Sprintf("POST /big HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s", len(big), big)).send(false, ok(big)).closeBoth()
		}, []string{"POST /big 200"}, ""},
		{"HEAD and 204 have no body", func(c *conn) {
			c.open().send(true, "HEAD /h HTTP/1.1\r\nHost: x\r\n\r\n").send(false, "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n").
				send(true, "DELETE /d HTTP/1.1\r\nHost: x\r\n\r\n").send(false, "HTTP/1.1 204 No Content\r\n\r\n").
				send(true, get("/z")).send(false, ok("z")).closeBoth()
		}, []string{"HEAD /h 200", "DELETE /d 204", "GET /z 200"}, ""},
		{"100 continue", func(c *conn) {
			c.open().send(true, "POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n").
				send(false, "HTTP/1.1 100 Continue\r\n\r\n").send(true, "abc").send(false, ok("done")).closeBoth()
		}, []string{"POST /p 200"}, ""},
		{"answer runs to the close", func(c *conn) {
			c.open().send(true, get("/c")).send(false, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nuntil the end").closeBoth()
		}, []string{"GET /c 200"}, ""},
		{"websocket upgrade", func(c *conn) {
			c.open().send(true, "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\n\r\n").
				send(false, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81\x05hello").send(true, "\x81\x85maskhello").closeBoth()
		}, []string{"GET /ws 101"}, FlowWebSocket},
		{"tls", func(c *conn) {
			c.open().send(true, "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03clienthello").send(false, "\x16\x03\x03\x00\x7aserverhello").closeBoth()
		}, nil, FlowTLS},
		{"http2 with prior knowledge", func(c *conn) {
			c.open().send(true, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00").closeBoth()
		}, nil, FlowH2},
		{"not HTTP", func(c *conn) {
			c.open().send(true, "*1\r\n$4\r\nPING\r\n").closeBoth()
		}, nil, FlowOther},
		{"no answer", func(c *conn) {
			c.open().send(true, get("/hang")).closeBoth()
		}, []string{"GET /hang 0"}, ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			c := newConn(t, 41000, target)
			row.conn(c)
			ex, notes, ctr := run(t, []uint16{target}, c)
			var got []string
			for _, e := range ex {
				st := 0
				if e.Resp != nil {
					st = e.Resp.Status
				}
				got = append(got, fmt.Sprintf("%s %s %d", e.Req.Method, e.Req.Path, st))
			}
			if strings.Join(got, "|") != strings.Join(row.want, "|") {
				t.Fatalf("exchanges %v, want %v", got, row.want)
			}
			kinds := ""
			for _, n := range notes {
				kinds += n.Kind
			}
			if kinds != row.note {
				t.Fatalf("flow notes %q, want %q", kinds, row.note)
			}
			if ctr.Gaps != 0 || ctr.Midstream != 0 {
				t.Fatalf("gaps %d midstream %d on a whole stream", ctr.Gaps, ctr.Midstream)
			}
		})
	}
}

// TestBodiesAndHeaders checks the bytes counted, the excerpt, the redaction
// and the state of an exchange.
func TestBodiesAndHeaders(t *testing.T) {
	body := "token sk-live-12345678901234567890 and the rest"
	c := newConn(t, 41001, target)
	c.open().send(true, "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: "+fmt.Sprint(len(body))+"\r\nCookie: a=1\r\n\r\n"+body).send(false, ok("answer")).closeBoth()
	ex, _, _ := run(t, []uint16{target}, c)
	if len(ex) != 1 {
		t.Fatalf("%d exchanges", len(ex))
	}
	e := ex[0]
	if e.State != StateComplete || e.Req.BodyBytes != int64(len(body)) || e.Resp.BodyBytes != 6 {
		t.Fatalf("%+v %+v", e, e.Req)
	}
	if strings.Contains(e.Req.BodyExcerpt, "sk-live") || !strings.Contains(e.Req.BodyExcerpt, "[REDACTED]") {
		t.Fatalf("excerpt not redacted: %q", e.Req.BodyExcerpt)
	}
	for _, h := range e.Req.Headers {
		if h.N == "Cookie" && h.V != "[REDACTED]" {
			t.Fatalf("cookie value kept: %+v", h)
		}
	}
	// With no redactor everything is hidden, not shown.
	r := NewRecorder(Config{Ports: []uint16{target}})
	var items []Item
	for _, f := range c.frames {
		items = append(items, r.Frame(f, testNow)...)
	}
	for _, it := range items {
		if e, isEx := it.Data.(Exchange); isEx {
			if e.Req.BodyExcerpt != "" || e.Req.Headers[0].V != "[REDACTED]" {
				t.Fatalf("zero redactor leaked %+v", e.Req)
			}
		}
	}
}

// TestIPv6 reads a flow over ::1.
func TestIPv6(t *testing.T) {
	c := newConn(t, 41002, target)
	c.v6 = true
	c.open().send(true, get("/six")).send(false, ok("x")).closeBoth()
	ex, _, _ := run(t, []uint16{target}, c)
	if len(ex) != 1 || ex[0].Server != "[::1]:8080" {
		t.Fatalf("%+v", ex)
	}
}

// TestOtherPortDropped keeps a flow to another port out of the recording.
func TestOtherPortDropped(t *testing.T) {
	c := newConn(t, 41003, 9999)
	c.open().send(true, get("/proxy")).send(false, ok("m")).closeBoth()
	ex, _, ctr := run(t, []uint16{target}, c)
	if len(ex) != 0 || ctr.OtherPort == 0 || ctr.Segments != 0 {
		t.Fatalf("%d exchanges, %+v", len(ex), ctr)
	}
}

// TestDuplicateAndReorder reads a stream whose frames came twice and out of
// order.
func TestDuplicateAndReorder(t *testing.T) {
	c := newConn(t, 41004, target)
	c.mss = 20
	c.open().send(true, get("/dup")).send(false, ok("reorder me please")).closeBoth()
	var frames [][]byte
	for i, f := range c.frames {
		frames = append(frames, f)
		if i%3 == 0 {
			frames = append(frames, f) // seen twice
		}
	}
	// Swap two neighbouring data segments of the request.
	frames[5], frames[6] = frames[6], frames[5]
	c2 := &conn{frames: frames}
	ex, _, ctr := run(t, []uint16{target}, c2)
	if len(ex) != 1 || ex[0].Req.Path != "/dup" || ex[0].Resp == nil || ex[0].Resp.Status != 200 || ctr.Gaps != 0 {
		t.Fatalf("%+v %+v", ex, ctr)
	}
}

// TestGapIsCounted drops a segment of the answer and expects the loss named.
func TestGapIsCounted(t *testing.T) {
	c := newConn(t, 41005, target)
	c.mss = 100
	c.open().send(true, get("/gap")).send(false, ok(strings.Repeat("x", 3000)))
	// Remove one middle data segment of the answer.
	var kept [][]byte
	dropped := false
	for i, f := range c.frames {
		if i == 12 && !dropped {
			dropped = true
			continue
		}
		kept = append(kept, f)
	}
	// Follow with enough later segments that the buffer overflows past the hole.
	c2 := &conn{frames: kept}
	ex, notes, ctr := run(t, []uint16{target}, c2)
	if ctr.Gaps == 0 {
		t.Fatalf("no gap counted: %+v", ctr)
	}
	found := false
	for _, n := range notes {
		found = found || n.Kind == FlowGap
	}
	if !found {
		t.Fatalf("no gap note: %+v", notes)
	}
	for _, e := range ex {
		if e.State == StateComplete {
			t.Fatalf("a cut exchange read as complete: %+v", e)
		}
	}
}

// TestMidstreamIsLabelled joins a connection after its start.
func TestMidstreamIsLabelled(t *testing.T) {
	c := newConn(t, 41006, target)
	c.open().send(true, get("/late")).send(false, ok("x")).closeBoth()
	_, _, ctr := run(t, []uint16{target}, &conn{frames: c.frames[3:]})
	if ctr.Midstream == 0 {
		t.Fatalf("midstream not counted: %+v", ctr)
	}
}

// TestManyFlowsAreBounded gives up the quietest connection past MaxFlows.
func TestManyFlowsAreBounded(t *testing.T) {
	r := NewRecorder(Config{Ports: []uint16{target}, Redact: testRedact, MaxFlows: 4})
	for i := 0; i < 10; i++ {
		c := newConn(t, uint16(42000+i), target)
		c.open().send(true, get("/p")[:20])
		for _, f := range c.frames {
			r.Frame(f, testNow.Add(testStep*0))
		}
	}
	if got := r.Counters(); got.Evicted != 6 || len(r.flows) > 4 {
		t.Fatalf("evicted %d, %d flows", got.Evicted, len(r.flows))
	}
}

// TestPendingRequestsAreBounded sends more requests than MaxPending with no
// answer: the connection stops being read, the loss is a counted gap (so the
// label reads incomplete), and what was held is written, not dropped.
func TestPendingRequestsAreBounded(t *testing.T) {
	r := NewRecorder(Config{Ports: []uint16{target}, Redact: testRedact, MaxPending: 4})
	c := newConn(t, 43001, target)
	c.open()
	for i := 0; i < 10; i++ {
		c.send(true, get(fmt.Sprintf("/p%d", i)))
	}
	var items []Item
	for _, f := range c.frames {
		items = append(items, r.Frame(f, testNow)...)
	}
	items = append(items, r.Close(testNow.Add(time.Second))...)
	ctr := r.Counters()
	if ctr.Gaps != 1 {
		t.Fatalf("gaps = %d, want 1: %+v", ctr.Gaps, ctr)
	}
	exchanges, gapNote := 0, false
	for _, it := range items {
		switch v := it.Data.(type) {
		case Exchange:
			exchanges++
		case FlowNote:
			gapNote = gapNote || v.Kind == FlowGap
		}
	}
	if exchanges != 4 || !gapNote {
		t.Fatalf("%d exchanges written, gap note %v", exchanges, gapNote)
	}
	if words := lossWords(&Parsed{Stats: &Stats{Gaps: ctr.Gaps}}); len(words) != 1 || strings.Contains(words[0], "0 bytes") {
		t.Fatalf("loss words %q", words)
	}
}

// TestHideOpenJSONString hides a JSON string the excerpt ends inside, and only
// that.
func TestHideOpenJSONString(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"cut value", `{"user":"ann","pwd":"hunt`, `{"user":"ann","pwd":"[REDACTED]"`},
		{"cut key", `{"user":"ann","pass`, `{"user":"ann",` + `"[REDACTED]"`},
		{"cut after an escape", `{"a":"x\"y","b":"sec\`, `{"a":"x\"y","b":"[REDACTED]"`},
		{"closed", `{"a":"b"}`, `{"a":"b"}`},
		{"closed then number", `{"a":"b","n":12`, `{"a":"b","n":12`},
		{"not json", `say "hello`, `say "hello`},
		{"array", `["a","b`, `["a","[REDACTED]"`},
		{"leading space", " \n{\"k\":\"v", " \n{\"k\":\"[REDACTED]\""},
	} {
		if got := hideOpenJSONString(tc.in); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}
