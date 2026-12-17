package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeGateClock drives a predecessorGate on a clock the test owns: wait
// moves it on, so a 45 s bound runs in no time.
type fakeGateClock struct{ t time.Time }

func (c *fakeGateClock) now() time.Time { return c.t }
func (c *fakeGateClock) wait(ctx context.Context, d time.Duration) {
	if ctx.Err() == nil {
		c.t = c.t.Add(d)
	}
}

// TestPredecessorGateBind pins how a new daemon waits for the listeners
// of the daemon it replaces (lead review of L-495): once with no gate, and
// with one until the bind takes, the predecessor has been gone for the
// margin, the overall bound passes, or the context ends.
func TestPredecessorGateBind(t *testing.T) {
	refused := errors.New("bind: address already in use")
	cases := []struct {
		name string
		gate bool
		// freeAfter: the bind succeeds from this try on (0: never).
		freeAfter int
		// aliveTries: the predecessor runs while fewer binds than this ran
		// (-1: it always runs).
		aliveTries int
		goneEarly  bool // the gate already saw the predecessor gone long ago
		cancel     bool
		wantOK     bool
		wantTries  int
		// wantWaitedAtLeast bounds the fake time spent.
		wantWaitedAtLeast time.Duration
	}{
		{name: "no gate, refused: one try", freeAfter: 0, aliveTries: -1, wantTries: 1},
		{name: "no gate, free: one try", freeAfter: 1, aliveTries: -1, wantOK: true, wantTries: 1},
		{name: "gate, free at once", gate: true, freeAfter: 1, aliveTries: -1, wantOK: true, wantTries: 1},
		{name: "gate, freed once the predecessor gives it up", gate: true, freeAfter: 4, aliveTries: -1, wantOK: true, wantTries: 4},
		{
			name: "gate, the predecessor never gives it up: the overall bound",
			gate: true, aliveTries: -1,
			wantTries:         int(predecessorBindBound/predecessorBindRetry) + 1,
			wantWaitedAtLeast: predecessorBindBound,
		},
		{
			name: "gate, the predecessor exits and nobody frees it: the margin",
			gate: true, aliveTries: 3,
			wantTries:         3 + int(predecessorGoneMargin/predecessorBindRetry),
			wantWaitedAtLeast: predecessorGoneMargin,
		},
		{name: "gate, freed just after the predecessor exits", gate: true, aliveTries: 3, freeAfter: 6, wantOK: true, wantTries: 6},
		{name: "gate, the predecessor was gone long ago: one try", gate: true, aliveTries: 0, goneEarly: true, wantTries: 1},
		{name: "gate, the context ends", gate: true, aliveTries: -1, cancel: true, wantTries: 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clock := &fakeGateClock{t: time.Unix(1_000_000, 0)}
			start := clock.t
			tries := 0
			var g *predecessorGate
			if c.gate {
				g = &predecessorGate{
					pid:   4242,
					alive: func(int) bool { return c.aliveTries < 0 || tries < c.aliveTries },
					now:   clock.now,
					wait:  clock.wait,
				}
				if c.goneEarly {
					g.goneAt.Store(start.Add(-time.Hour).UnixNano())
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if c.cancel {
				cancel()
			}
			ln, err := g.bind(ctx, func() (net.Listener, error) {
				tries++
				if c.freeAfter > 0 && tries >= c.freeAfter {
					return &stubListener{}, nil
				}
				return nil, refused
			})
			if (err == nil) != c.wantOK || (ln != nil) != c.wantOK {
				t.Fatalf("bind = (%v, %v), want ok=%v", ln, err, c.wantOK)
			}
			if !c.wantOK && !errors.Is(err, refused) {
				t.Fatalf("a gate that gives up returns the bind's own error, got %v", err)
			}
			if tries != c.wantTries {
				t.Fatalf("tries = %d, want %d", tries, c.wantTries)
			}
			if waited := clock.t.Sub(start); waited < c.wantWaitedAtLeast {
				t.Fatalf("gave up after %s, want at least %s", waited, c.wantWaitedAtLeast)
			}
		})
	}
	if predecessorBindBound <= restartDrainBound {
		t.Fatalf("predecessorBindBound %s must outlast restartDrainBound %s, the longest a predecessor serves after ready", predecessorBindBound, restartDrainBound)
	}
}

// stubListener is a listener that serves nothing.
type stubListener struct{ closed bool }

func (l *stubListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (l *stubListener) Close() error              { l.closed = true; return nil }
func (l *stubListener) Addr() net.Addr            { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

// TestPredecessorFrom: the gate is built only from a pid that names another
// process, and the variable is removed whatever it held.
func TestPredecessorFrom(t *testing.T) {
	const self = 100
	for _, c := range []struct {
		raw  string
		want int // 0: no gate
	}{
		{raw: "", want: 0},
		{raw: "not-a-pid", want: 0},
		{raw: "0", want: 0},
		{raw: "-5", want: 0},
		{raw: strconv.Itoa(self), want: 0},
		{raw: " 4242 ", want: 4242},
	} {
		unset := false
		g := predecessorFrom(func(k string) string {
			if k != predecessorPIDEnv {
				t.Fatalf("read %s", k)
			}
			return c.raw
		}, func(k string) error { unset = k == predecessorPIDEnv; return nil }, self)
		if !unset {
			t.Fatalf("%q: the variable was not removed", c.raw)
		}
		switch {
		case c.want == 0 && g != nil:
			t.Fatalf("%q: a gate for %d, want none", c.raw, g.pid)
		case c.want != 0 && (g == nil || g.pid != c.want || g.alive == nil || g.now == nil || g.wait == nil):
			t.Fatalf("%q: gate %+v, want pid %d with its seams set", c.raw, g, c.want)
		}
	}
}

// TestPredecessorEnvNamesThisProcessOnce: an earlier value is replaced.
func TestPredecessorEnvNamesThisProcessOnce(t *testing.T) {
	env := predecessorEnv([]string{"A=1", predecessorPIDEnv + "=7", "B=2"}, 99)
	joined := strings.Join(env, "\n")
	if strings.Count(joined, predecessorPIDEnv+"=") != 1 || !strings.Contains(joined, predecessorPIDEnv+"=99") {
		t.Fatalf("env = %v", env)
	}
	if !strings.Contains(joined, "A=1") || !strings.Contains(joined, "B=2") {
		t.Fatalf("other variables lost: %v", env)
	}
}

// TestDaemonListenersReleaseFreesEveryAddress pins the hand-over: release
// gives up every listener at once, so another process binds the address,
// while the server's Accept waits instead of failing; a listener its owner
// closed is dropped from the registry.
func TestDaemonListenersReleaseFreesEveryAddress(t *testing.T) {
	reg := newDaemonListeners(func() *predecessorGate { return nil })
	ctx := context.Background()
	addrs := make([]string, 2)
	served := make([]net.Listener, 2)
	acceptErr := make(chan error, 2)
	for i := range addrs {
		probe, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := probe.Addr().String()
		_ = probe.Close()
		ln, err := reg.listen(ctx, "listener "+strconv.Itoa(i), func() (net.Listener, error) { return net.Listen("tcp", addr) })
		if err != nil {
			t.Fatal(err)
		}
		addrs[i], served[i] = addr, ln
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					acceptErr <- err
					return
				}
				_ = c.Close()
			}
		}()
	}
	t.Cleanup(func() {
		for _, ln := range served {
			_ = ln.Close()
		}
	})
	if got := len(reg.names()); got != 2 {
		t.Fatalf("names = %d, want 2", got)
	}
	if err := reg.release(); err != nil {
		t.Fatalf("release: %v", err)
	}
	if got := reg.names(); len(got) != 0 {
		t.Fatalf("still serving after release: %v", got)
	}
	for _, addr := range addrs {
		other, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("the address %s is not free after release: %v", addr, err)
		}
		_ = other.Close()
	}
	select {
	case err := <-acceptErr:
		t.Fatalf("a released listener's Accept ended (%v); it waits so the server does not end", err)
	case <-time.After(100 * time.Millisecond):
	}

	// A listener its owner closed is dropped at the next listen.
	_ = served[0].Close()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	third, err := reg.listen(ctx, "third", func() (net.Listener, error) { return probe, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = third.Close() })
	reg.mu.Lock()
	n := len(reg.held)
	reg.mu.Unlock()
	if n != 2 {
		t.Fatalf("held = %d, want 2 (the closed one dropped)", n)
	}
}

// TestDaemonListenersWaitForThePredecessor: in a daemon that replaces
// another one, a listen the predecessor still holds is tried again and
// takes the address once the predecessor gives it up.
func TestDaemonListenersWaitForThePredecessor(t *testing.T) {
	old, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := old.Addr().String()
	gate := &predecessorGate{pid: 4242, alive: func(int) bool { return true }, now: time.Now, wait: waitOrDone}
	reg := newDaemonListeners(func() *predecessorGate { return gate })
	go func() {
		time.Sleep(200 * time.Millisecond)
		_ = old.Close()
	}()
	ln, err := reg.listen(context.Background(), "otlp receiver "+addr, func() (net.Listener, error) { return net.Listen("tcp", addr) })
	if err != nil {
		t.Fatalf("listen did not wait for the predecessor: %v", err)
	}
	_ = ln.Close()
}

// TestListenFuncKeepsEachAddress: the Options.Listen shape goes through
// the registry under name plus address.
func TestListenFuncKeepsEachAddress(t *testing.T) {
	reg := newDaemonListeners(func() *predecessorGate { return nil })
	ln, err := reg.listenFunc(context.Background(), "otlp receiver")("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	names := reg.names()
	if len(names) != 1 || names[0] != "otlp receiver 127.0.0.1:0" {
		t.Fatalf("names = %v", names)
	}
}

// TestDaemonListenersTCPPorts: the TCP port of every kept listener is listed (the
// API access test refuses a base address on one of them), a closed one is not, and
// a listener that is not TCP has none.
func TestDaemonListenersTCPPorts(t *testing.T) {
	d := newDaemonListeners(func() *predecessorGate { return nil })
	open := func(name string) net.Listener {
		t.Helper()
		ln, err := d.listen(context.Background(), name, func() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		return ln
	}
	a, b := open("a"), open("b")
	port := func(ln net.Listener) int { return ln.Addr().(*net.TCPAddr).Port }
	got := d.tcpPorts()
	if len(got) != 2 || !(got[0] == port(a) && got[1] == port(b) || got[0] == port(b) && got[1] == port(a)) {
		t.Fatalf("ports %v, want %d and %d", got, port(a), port(b))
	}
	_ = b.Close()
	if got := d.tcpPorts(); len(got) != 1 || got[0] != port(a) {
		t.Fatalf("ports %v after one was closed, want only %d", got, port(a))
	}
}
