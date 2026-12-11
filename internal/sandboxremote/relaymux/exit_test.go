package relaymux

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// exitPair starts a pair whose home side hands the guest attachKey.
func exitPair(t *testing.T, attachKey []byte) (*Host, *Guest) {
	t.Helper()
	hc, gc := net.Pipe()
	ch := make(chan *Host, 1)
	go func() {
		h, err := ServeHost(context.Background(), stack(hc), HostOptions{
			Options: Options{RunID: "run-1", Secret: testSecret}, Rand: rand.Reader,
			Kinds: map[string]bool{}, AttachKey: attachKey,
			Dial: func(context.Context, string) (io.ReadWriteCloser, error) { return nil, errors.New("none") },
		})
		if err != nil {
			t.Error(err)
		}
		ch <- h
	}()
	g, err := DialGuest(context.Background(), stack(gc), Options{RunID: "run-1", Secret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	h := <-ch
	t.Cleanup(func() { h.Close(); g.Close() })
	return h, g
}

// waitExit polls the home side's agent exit.
func waitExit(h *Host) (int, bool) {
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if c, ok := h.AgentExit(); ok {
			return c, ok
		}
	}
	return h.AgentExit()
}

// TestMuxAgentExit (reattach review round 2, item 3): the agent's exit
// status reaches the home side only inside the authenticated channel, a
// zero status included; a guest whose hello carried no attach key cannot
// send one; a second exit ends the session.
func TestMuxAgentExit(t *testing.T) {
	h, g := exitPair(t, bytes.Repeat([]byte{5}, 32))
	if _, ok := h.AgentExit(); ok {
		t.Fatal("an exit before any was sent")
	}
	if err := g.SendExit(0); err != nil {
		t.Fatal(err)
	}
	if c, ok := waitExit(h); !ok || c != 0 {
		t.Fatalf("exit = %d %v, want 0 true", c, ok)
	}
	// The home side fails the session on the second exit and closes the
	// pipe, possibly while this write is still going out, so its error is
	// not the test's verdict: the session ending is.
	_ = g.SendExit(3)
	select {
	case <-h.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("a second exit did not end the session")
	}
	if c, _ := h.AgentExit(); c != 0 {
		t.Fatalf("a second exit replaced the first: %d", c)
	}

	h2, g2 := exitPair(t, nil)
	if err := g2.SendExit(7); !errors.Is(err, errNoExitChannel) {
		t.Fatalf("SendExit with no attach key = %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, ok := h2.AgentExit(); ok {
		t.Fatal("an exit arrived from a session with no attach key")
	}

	// Round 3: a guest that sends a raw exit control anyway (a forged one,
	// past SendExit's own refusal) on a session whose home side handed no
	// attach key fails the session, and the home side records no exit.
	h3, g3 := exitPair(t, nil)
	code := 9
	_ = g3.s.sendControl(control{Op: opExit, Code: &code}) // the session may close under the write

	select {
	case <-h3.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("a raw exit on a keyless session did not fail it")
	}
	if !errors.Is(h3.Err(), ErrProtocol) {
		t.Fatalf("the keyless session failed with %v, want a protocol error", h3.Err())
	}
	if _, ok := h3.AgentExit(); ok {
		t.Fatal("a raw exit on a keyless session was recorded as the agent's end")
	}
	// An exit with no status fails a keyed session the same way.
	h4, g4 := exitPair(t, bytes.Repeat([]byte{5}, 32))
	_ = g4.s.sendControl(control{Op: opExit})

	select {
	case <-h4.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("an exit with no status did not fail the session")
	}
	if _, ok := h4.AgentExit(); ok {
		t.Fatal("an exit with no status was recorded")
	}
}
