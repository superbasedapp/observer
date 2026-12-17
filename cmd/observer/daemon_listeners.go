package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/marmutapp/superbased-observer/internal/diag"
	"github.com/marmutapp/superbased-observer/internal/listenhandover"
)

// daemon_listeners.go: the one seam every listener `observer start` opens
// beside the proxy and the dashboard goes through (operator ruling L-495,
// lead review 2026-12-15).
//
// A daemon that replaces another one while it still runs (the restart by
// respawn, restart_respawn.go, and the in-place update's successor,
// update_handshake.go) starts while the old daemon still holds its ports
// and IPC endpoints. The proxy and the dashboard have their own hand-over;
// every other listener (the session-attach channel, the OTLP receiver, the
// browser listener, the security and prompt-judge endpoints, the MCP relay,
// the sandbox relay, the process bridge, the tailnet backend, pprof) binds
// here:
//
//   - in the new daemon, a bind the predecessor still blocks is tried again
//     until it succeeds, or the predecessor has been gone for a margin, or
//     an overall bound above restartDrainBound passes (predecessorGate).
//     Nothing is logged and no status is recorded while it is retried; the
//     caller sees only the final result. Outside a hand-over the gate is nil
//     and the bind runs once, as before;
//   - in every daemon, the listener is kept (wrapped so it can be given up
//     without ending the server around it), so a hand-over can give them
//     all up at once: the respawn once the new daemon said "ready" (never
//     before, so a restart that does not take keeps every listener), the
//     update when it releases the proxy and the dashboard.
//
// None of these listeners is on the "ready" condition: a new daemon serves
// the proxy and the dashboard first, and these follow within moments.
// daemonListenerSites (daemon_listeners_sites_test.go) lists every place the
// daemon opens a listener, so a new one cannot miss this seam.

// predecessorPIDEnv names the daemon a new one replaces: set by the
// restart by respawn and by the update handshake, read and removed first
// thing in main() (claimPredecessor).
const predecessorPIDEnv = "OBSERVER_PREDECESSOR_PID"

// Bounds of the wait for a predecessor's listener. A var block so tests
// shorten them.
var (
	// predecessorBindBound caps the whole wait: above restartDrainBound, the
	// longest a predecessor keeps serving once the new daemon is ready.
	predecessorBindBound = restartDrainBound + 15*time.Second
	// predecessorGoneMargin: how long a bind is still tried once the
	// predecessor process has exited (its sockets close with it).
	predecessorGoneMargin = 5 * time.Second
	// predecessorBindRetry: how often a refused bind is tried again.
	predecessorBindRetry = 50 * time.Millisecond
)

// predecessorGate is how a new daemon waits for the listeners of the daemon
// it replaces. Nil outside a hand-over: then a bind runs once.
type predecessorGate struct {
	pid   int
	alive func(pid int) bool
	now   func() time.Time
	// wait sleeps for d or until ctx ends.
	wait func(ctx context.Context, d time.Duration)
	// goneAt is when a bind first found the predecessor gone (unix
	// nanoseconds, 0 while it was not). Once it has been gone for
	// predecessorGoneMargin, a bind runs once, as with no gate: a listener
	// started hours later whose port another program holds fails at once.
	goneAt atomic.Int64
}

// processPredecessor is this process's gate (nil unless it replaces a
// running daemon).
var processPredecessor *predecessorGate

// claimPredecessor reads and removes predecessorPIDEnv, so no process this
// daemon starts inherits it. It runs first thing in main().
func claimPredecessor() {
	processPredecessor = predecessorFrom(os.Getenv, os.Unsetenv, os.Getpid())
}

// predecessorFrom builds the gate from the environment: nil when the
// variable is unset, not a pid, or names this process.
func predecessorFrom(get func(string) string, unset func(string) error, self int) *predecessorGate {
	raw := strings.TrimSpace(get(predecessorPIDEnv))
	_ = unset(predecessorPIDEnv)
	pid, err := strconv.Atoi(raw)
	if err != nil || pid <= 0 || pid == self {
		return nil
	}
	return &predecessorGate{pid: pid, alive: diag.ProcessAlive, now: time.Now, wait: waitOrDone}
}

// predecessorEnv is env with predecessorPIDEnv naming this process (an
// earlier value removed).
func predecessorEnv(env []string, pid int) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, predecessorPIDEnv+"=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, predecessorPIDEnv+"="+strconv.Itoa(pid))
}

// waitOrDone sleeps for d, or less when ctx ends.
func waitOrDone(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// bind runs bind once; in a daemon that replaces another one, a refused
// bind is tried again until it succeeds, the predecessor has been gone for
// predecessorGoneMargin, predecessorBindBound passes, or ctx ends. The last
// error is returned when it gives up.
func (g *predecessorGate) bind(ctx context.Context, bind func() (net.Listener, error)) (net.Listener, error) {
	ln, err := bind()
	if g == nil || err == nil {
		return ln, err
	}
	start := g.now()
	for {
		now := g.now()
		if ctx.Err() != nil || now.Sub(start) >= predecessorBindBound || g.goneFor(now) >= predecessorGoneMargin {
			return nil, err
		}
		g.wait(ctx, predecessorBindRetry)
		if ln, err = bind(); err == nil {
			return ln, nil
		}
	}
}

// goneFor reports how long the predecessor has been known to be gone (0
// while it runs), recording the first time a bind found it gone.
func (g *predecessorGate) goneFor(now time.Time) time.Duration {
	if at := g.goneAt.Load(); at != 0 {
		return now.Sub(time.Unix(0, at))
	}
	if g.alive(g.pid) {
		return 0
	}
	g.goneAt.CompareAndSwap(0, now.UnixNano())
	return now.Sub(time.Unix(0, g.goneAt.Load()))
}

// daemonListeners is the one owner of this daemon's secondary listeners.
type daemonListeners struct {
	mu   sync.Mutex
	held map[*listenhandover.Resumable]string
	// gate is the predecessor gate (processPredecessor, read at each bind).
	gate func() *predecessorGate
}

// processDaemonListeners is this process's registry.
var processDaemonListeners = newDaemonListeners(func() *predecessorGate { return processPredecessor })

func newDaemonListeners(gate func() *predecessorGate) *daemonListeners {
	return &daemonListeners{held: map[*listenhandover.Resumable]string{}, gate: gate}
}

// listen opens the listener name through bind (see the file comment) and
// keeps it, so a hand-over can give it up. The returned listener serves as
// the one bind returned; closing it ends it for good.
func (d *daemonListeners) listen(ctx context.Context, name string, bind func() (net.Listener, error)) (net.Listener, error) {
	ln, err := d.gate().bind(ctx, bind)
	if err != nil {
		return nil, err
	}
	res := listenhandover.NewResumableFunc(ln, bind)
	d.mu.Lock()
	for r := range d.held {
		if r.Closed() {
			delete(d.held, r) // its owner stopped it (a receiver that was turned off)
		}
	}
	d.held[res] = name
	d.mu.Unlock()
	return res, nil
}

// listenFunc is listen in the shape a package's Options.Listen takes (the
// OTLP receiver, the browser listener, the process bridge): each address it
// is asked for is kept as name plus the address.
func (d *daemonListeners) listenFunc(ctx context.Context, name string) func(network, addr string) (net.Listener, error) {
	return func(network, addr string) (net.Listener, error) {
		return d.listen(ctx, name+" "+addr, func() (net.Listener, error) { return net.Listen(network, addr) })
	}
}

// release gives up every listener kept here at once: each socket or
// endpoint closes, so the daemon that replaces this one can bind it, while
// the server around it waits instead of ending (and stops for good with
// the daemon). It reports the listeners that could not be given up.
func (d *daemonListeners) release() error {
	d.mu.Lock()
	held := make(map[*listenhandover.Resumable]string, len(d.held))
	for r, name := range d.held {
		held[r] = name
	}
	d.mu.Unlock()
	var errs []error
	for r, name := range held {
		if err := r.Suspend(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// tcpPorts lists the TCP ports of the listeners kept here that are not closed.
// A listener given up for a hand-over (suspended) is listed: it comes back.
func (d *daemonListeners) tcpPorts() []int {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []int
	for r := range d.held {
		if r.Closed() {
			continue
		}
		if a, ok := r.Addr().(*net.TCPAddr); ok && a.Port > 0 && !slices.Contains(out, a.Port) {
			out = append(out, a.Port)
		}
	}
	return out
}

// names lists the listeners kept here that still serve (for the log and
// tests).
func (d *daemonListeners) names() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for r, name := range d.held {
		if !r.Suspended() && !r.Closed() {
			out = append(out, name)
		}
	}
	return out
}
