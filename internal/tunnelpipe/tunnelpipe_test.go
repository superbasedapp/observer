package tunnelpipe

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// TestDecide walks the rule table one row per case.
func TestDecide(t *testing.T) {
	t0 := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	lim := Limits{Idle: 10 * time.Minute, MaxLife: time.Hour, Quiet: 30 * time.Second, LifeQuiet: 2 * time.Minute}
	at := t0.Add
	for _, tc := range []struct {
		name string
		f    Facts
		want Decision
	}{
		{"fresh tunnel, no bytes yet", Facts{Now: at(time.Second), Start: t0}, Decision{}},
		{"idle from the start", Facts{Now: at(10 * time.Minute), Start: t0}, Decision{Close: true, Reason: ReasonIdle}},
		{"idle after a response", Facts{Now: at(11 * time.Minute), Start: t0, LastUp: at(30 * time.Second), LastDown: at(time.Minute)}, Decision{Close: true, Reason: ReasonIdle}},
		{"idle with a write stuck on a reader that never reads", Facts{Now: at(11 * time.Minute), Start: t0, LastUp: at(30 * time.Second), LastDown: at(time.Minute), Busy: true}, Decision{Close: true, Reason: ReasonIdle}},
		{"busy, not stopping", Facts{Now: at(5 * time.Minute), Start: t0, LastUp: at(4 * time.Minute), LastDown: at(5*time.Minute - time.Second)}, Decision{}},
		{"stopping, a response pausing 3s mid-stream", Facts{Now: at(time.Minute), Start: t0, LastUp: at(30 * time.Second), LastDown: at(time.Minute - 3*time.Second), Stopping: true}, Decision{}},
		{"stopping, a response pausing 25s mid-stream", Facts{Now: at(time.Minute), Start: t0, LastUp: at(10 * time.Second), LastDown: at(time.Minute - 25*time.Second), Stopping: true}, Decision{}},
		{"stopping, quiet 30s after a response", Facts{Now: at(time.Minute), Start: t0, LastUp: at(10 * time.Second), LastDown: at(30 * time.Second), Stopping: true}, Decision{Close: true, Reason: ReasonStopped}},
		{"stopping, request waiting 10s for its answer", Facts{Now: at(time.Minute), Start: t0, LastUp: at(50 * time.Second), LastDown: at(40 * time.Second), Stopping: true}, Decision{}},
		{"stopping, request waiting past Quiet", Facts{Now: at(time.Minute), Start: t0, LastUp: at(25 * time.Second), LastDown: at(20 * time.Second), Stopping: true}, Decision{Close: true, Reason: ReasonStopped}},
		{"stopping, quiet but a write still in progress", Facts{Now: at(2 * time.Minute), Start: t0, LastUp: at(10 * time.Second), LastDown: at(30 * time.Second), Stopping: true, Busy: true}, Decision{}},
		{"stopping, nothing sent yet, quiet", Facts{Now: at(30 * time.Second), Start: t0, Stopping: true}, Decision{Close: true, Reason: ReasonStopped}},
		{"stopping, nothing sent yet, not quiet yet", Facts{Now: at(3 * time.Second), Start: t0, Stopping: true}, Decision{}},
		{"past max life, busy", Facts{Now: at(time.Hour + time.Second), Start: t0, LastUp: at(time.Hour - time.Minute), LastDown: at(time.Hour)}, Decision{}},
		{"past max life, a response pausing 30s", Facts{Now: at(time.Hour + 30*time.Second), Start: t0, LastUp: at(time.Hour - time.Minute), LastDown: at(time.Hour)}, Decision{}},
		{"past max life, quiet past LifeQuiet", Facts{Now: at(time.Hour + 2*time.Minute), Start: t0, LastUp: at(time.Hour - time.Minute), LastDown: at(time.Hour)}, Decision{Close: true, Reason: ReasonLifetime}},
		{"past max life, quiet past LifeQuiet but writing", Facts{Now: at(time.Hour + 2*time.Minute), Start: t0, LastUp: at(time.Hour - time.Minute), LastDown: at(time.Hour), Busy: true}, Decision{}},
		{"past max life plus idle, still busy", Facts{Now: at(time.Hour + 10*time.Minute), Start: t0, LastUp: at(time.Hour + 10*time.Minute), LastDown: at(time.Hour + 10*time.Minute)}, Decision{Close: true, Reason: ReasonLifetime}},
		{"refused 5s ago, streaming", Facts{Now: at(time.Minute), Start: t0, LastUp: at(10 * time.Second), LastDown: at(time.Minute - time.Second), RefusedSince: at(55 * time.Second)}, Decision{}},
		{"refused 5s ago, quiet 30s", Facts{Now: at(time.Minute), Start: t0, LastUp: at(10 * time.Second), LastDown: at(30 * time.Second), RefusedSince: at(55 * time.Second)}, Decision{Close: true, Reason: ReasonRefused}},
		{"refused 30s ago, still streaming", Facts{Now: at(time.Minute), Start: t0, LastUp: at(time.Minute - time.Second), LastDown: at(time.Minute), RefusedSince: at(30 * time.Second)}, Decision{Close: true, Reason: ReasonRefused}},
		{"refused 30s ago, a write in progress", Facts{Now: at(time.Minute), Start: t0, LastUp: at(time.Minute - time.Second), LastDown: at(time.Minute), RefusedSince: at(30 * time.Second), Busy: true}, Decision{Close: true, Reason: ReasonRefused}},
		{"refused 29s ago, a write in progress", Facts{Now: at(time.Minute), Start: t0, LastUp: at(10 * time.Second), LastDown: at(20 * time.Second), RefusedSince: at(31 * time.Second), Busy: true}, Decision{}},
		{"refused and stopping, quiet", Facts{Now: at(time.Minute), Start: t0, LastDown: at(30 * time.Second), RefusedSince: at(59 * time.Second), Stopping: true}, Decision{Close: true, Reason: ReasonRefused}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Decide(lim, tc.f); got != tc.want {
				t.Fatalf("Decide = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestDecideDefaults: a zero Limits takes the documented defaults, and the
// drain's quiet stays under the node's 90s default update drain.
func TestDecideDefaults(t *testing.T) {
	l := Limits{}.withDefaults()
	if l.Idle != DefaultIdle || l.MaxLife != DefaultMaxLife || l.Quiet != DefaultQuiet || l.LifeQuiet != DefaultLifeQuiet || l.Tick != DefaultTick || l.Now == nil {
		t.Fatalf("defaults = %+v", l)
	}
	if DefaultQuiet >= 90*time.Second {
		t.Fatalf("DefaultQuiet %s must stay under the 90s default update drain", DefaultQuiet)
	}
	if DefaultLifeQuiet <= DefaultQuiet || DefaultLifeQuiet >= DefaultIdle {
		t.Fatalf("DefaultLifeQuiet %s must sit between DefaultQuiet and DefaultIdle", DefaultLifeQuiet)
	}
}

// tcpPair returns the two ends of a loopback TCP connection.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- nil
			return
		}
		ch <- c
	}()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-ch
	if b == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return a, b
}

// pipeUnderTest wires client <-> [tunnel] <-> upstream and returns the far
// ends: what the client process and the upstream server hold.
func pipeUnderTest(t *testing.T, lim Limits) (clientEnd, upstreamEnd net.Conn, tun *Tunnel, done <-chan Stats) {
	t.Helper()
	clientEnd, tunClient := tcpPair(t)
	tunUp, upstreamEnd := tcpPair(t)
	tun = New(tunClient, tunUp, lim)
	ch := make(chan Stats, 1)
	go func() { ch <- tun.Run() }()
	return clientEnd, upstreamEnd, tun, ch
}

func waitStats(t *testing.T, done <-chan Stats, within time.Duration) Stats {
	t.Helper()
	select {
	case s := <-done:
		return s
	case <-time.After(within):
		t.Fatalf("tunnel still open after %s", within)
		return Stats{}
	}
}

// TestPipeCopiesBothWays: bytes cross both ways, are counted, and a clean
// close on both sides ends the tunnel with ReasonEnded.
func TestPipeCopiesBothWays(t *testing.T) {
	c, u, _, done := pipeUnderTest(t, Limits{Tick: 10 * time.Millisecond})
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(u, got); err != nil || string(got) != "hello" {
		t.Fatalf("upstream read %q, %v", got, err)
	}
	if _, err := u.Write([]byte("world!")); err != nil {
		t.Fatal(err)
	}
	got = make([]byte, 6)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "world!" {
		t.Fatalf("client read %q, %v", got, err)
	}
	_ = c.Close()
	_ = u.Close()
	s := waitStats(t, done, 5*time.Second)
	if s.Sent != 5 || s.Received != 6 || s.Reason != ReasonEnded {
		t.Fatalf("stats = %+v", s)
	}
}

// TestPipeIdleCloses (ZEN-2): a tunnel no byte crosses is closed after Idle,
// and both far ends see the close.
func TestPipeIdleCloses(t *testing.T) {
	c, u, _, done := pipeUnderTest(t, Limits{Idle: 150 * time.Millisecond, Tick: 10 * time.Millisecond})
	s := waitStats(t, done, 5*time.Second)
	if s.Reason != ReasonIdle {
		t.Fatalf("reason = %q, want idle", s.Reason)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("client end still open")
	}
	_ = u.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := u.Read(make([]byte, 1)); err == nil {
		t.Fatal("upstream end still open")
	}
}

// TestPipeStopWindsDownWhenQuiet (ZEN-1): while Stop is true, a tunnel
// whose response is still streaming stays open, and closes once no byte has
// crossed for Quiet.
func TestPipeStopWindsDownWhenQuiet(t *testing.T) {
	var stop atomic.Bool
	lim := Limits{Quiet: 300 * time.Millisecond, Tick: 10 * time.Millisecond, Stop: stop.Load}
	c, u, _, done := pipeUnderTest(t, lim)
	// A request and a streamed response.
	if _, err := c.Write([]byte("req")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(u, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	stop.Store(true)
	for i := 0; i < 5; i++ {
		if _, err := u.Write([]byte("chunk")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
			t.Fatalf("stream cut while busy: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	select {
	case s := <-done:
		t.Fatalf("tunnel closed while streaming: %+v", s)
	default:
	}
	s := waitStats(t, done, 5*time.Second)
	if s.Reason != ReasonStopped || s.Received != 25 || s.Sent != 3 {
		t.Fatalf("stats = %+v", s)
	}
}

// TestPipeRefuseClosesABusyTunnel (v1.49.2 review R2-S4): once Refuse
// answers true, a tunnel that never pauses is closed when the refusal has
// stood for Quiet; a refusal that lifts before then starts the count again.
func TestPipeRefuseClosesABusyTunnel(t *testing.T) {
	var refuse atomic.Bool
	lim := Limits{Quiet: time.Second, Tick: 10 * time.Millisecond, Refuse: refuse.Load}
	c, u, _, done := pipeUnderTest(t, lim)
	stream := func(d time.Duration) {
		t.Helper()
		for end := time.Now().Add(d); time.Now().Before(end); {
			if _, err := u.Write([]byte("chunk")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
				t.Fatalf("stream cut: %v", err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	// Refused for less than Quiet, then allowed again: the stream goes on.
	refuse.Store(true)
	stream(150 * time.Millisecond)
	refuse.Store(false)
	stream(250 * time.Millisecond)
	select {
	case s := <-done:
		t.Fatalf("tunnel closed though the refusal lifted: %+v", s)
	default:
	}
	// Refused for good: the busy tunnel closes within Quiet or so.
	refuse.Store(true)
	start := time.Now()
	for {
		if _, err := u.Write([]byte("chunk")); err != nil {
			break
		}
		if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("a refused busy tunnel stayed open")
		}
		time.Sleep(20 * time.Millisecond)
	}
	s := waitStats(t, done, 5*time.Second)
	if s.Reason != ReasonRefused {
		t.Fatalf("stats = %+v, want reason %q", s, ReasonRefused)
	}
	if took := time.Since(start); took < 900*time.Millisecond {
		t.Fatalf("closed %s after the refusal, before Quiet", took)
	}
}

// TestPipeStopDoesNotCutAPausedResponse (v1.49.2 FORKFIX review S1): with
// the default limits, a streamed response that pauses 3 s mid-stream while
// the proxy drains is not cut; before, a 2 s quiet after an upstream byte
// closed it.
func TestPipeStopDoesNotCutAPausedResponse(t *testing.T) {
	t.Parallel()
	lim := Limits{Tick: 10 * time.Millisecond, Stop: func() bool { return true }}
	c, u, tun, done := pipeUnderTest(t, lim)
	if _, err := c.Write([]byte("req")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(u, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Write([]byte("event: thinking\n\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 17)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	select {
	case s := <-done:
		t.Fatalf("a response paused 3s while draining was cut: %+v", s)
	default:
	}
	if _, err := u.Write([]byte("data: rest\n\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 12)); err != nil {
		t.Fatalf("the rest of the response did not arrive: %v", err)
	}
	tun.Close()
	if s := waitStats(t, done, 5*time.Second); s.Received != 29 {
		t.Fatalf("stats = %+v", s)
	}
}

// TestPipeStopWaitsForAnAnswer: a request still waiting for its answer gets
// the same Quiet as a response.
func TestPipeStopWaitsForAnAnswer(t *testing.T) {
	stop := func() bool { return true }
	lim := Limits{Quiet: 400 * time.Millisecond, Tick: 10 * time.Millisecond, Stop: stop}
	c, u, _, done := pipeUnderTest(t, lim)
	start := time.Now()
	if _, err := c.Write([]byte("req")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(u, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	s := waitStats(t, done, 5*time.Second)
	if s.Reason != ReasonStopped {
		t.Fatalf("reason = %q", s.Reason)
	}
	if el := time.Since(start); el < 350*time.Millisecond {
		t.Fatalf("closed after %s, before Quiet", el)
	}
}

// gatedConn holds every Write until open is closed: a client that is slow
// to read.
type gatedConn struct {
	net.Conn
	open chan struct{}
}

func (g *gatedConn) Write(b []byte) (int, error) {
	<-g.open
	return g.Conn.Write(b)
}

// TestPipeStopWaitsForAWriteInProgress (review S1, the stamp at read): a
// response the client has not yet taken is still in flight, so a stopping
// tunnel does not close on it however long the write waits (Idle still
// bounds it), and the quiet counts from the delivered write.
func TestPipeStopWaitsForAWriteInProgress(t *testing.T) {
	clientEnd, tunClient := tcpPair(t)
	tunUp, upstreamEnd := tcpPair(t)
	gate := &gatedConn{Conn: tunClient, open: make(chan struct{})}
	lim := Limits{Quiet: 100 * time.Millisecond, Tick: 10 * time.Millisecond, Stop: func() bool { return true }}
	tun := New(gate, tunUp, lim)
	done := make(chan Stats, 1)
	go func() { done <- tun.Run() }()
	if _, err := upstreamEnd.Write([]byte("chunk")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	select {
	case s := <-done:
		t.Fatalf("closed with a write in progress: %+v", s)
	default:
	}
	opened := time.Now()
	close(gate.open)
	if _, err := io.ReadFull(clientEnd, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	s := waitStats(t, done, 5*time.Second)
	if s.Reason != ReasonStopped || s.Received != 5 {
		t.Fatalf("stats = %+v", s)
	}
	if el := time.Since(opened); el < 90*time.Millisecond {
		t.Fatalf("closed %s after the write was delivered, before Quiet", el)
	}
}

// TestTunnelClose: Close ends a busy tunnel at once (an owner's grace ran
// out) and keeps the reason.
func TestTunnelClose(t *testing.T) {
	c, _, tun, done := pipeUnderTest(t, Limits{Tick: 10 * time.Millisecond})
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	tun.Close()
	tun.Close()
	s := waitStats(t, done, 5*time.Second)
	if s.Reason != ReasonClosed {
		t.Fatalf("reason = %q, want closed", s.Reason)
	}
}
