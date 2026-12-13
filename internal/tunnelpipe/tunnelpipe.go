package tunnelpipe

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Defaults for a zero Limits field.
const (
	// DefaultIdle closes a tunnel no byte has crossed for ten minutes.
	DefaultIdle = 10 * time.Minute
	// DefaultMaxLife winds a tunnel down after an hour (a keep-alive
	// connection that carries many requests; the client opens a new one).
	DefaultMaxLife = time.Hour
	// DefaultQuiet is the pause, in either direction, that lets a draining
	// or stopping tunnel close. The pipe cannot see where a response ends
	// (TLS end to end), and a streamed response can pause mid-stream (a
	// reasoning model thinking, a long tool-call argument), so a short pause
	// is never read as "between requests" (v1.49.2 FORKFIX review S1: a 2 s
	// rule cut such a response). It stays well under the node's default
	// 90-second update drain, so an idle tunnel never makes a drain time out
	// on its own; a stream that never pauses this long is left to the
	// drain's deadline and the stopping proxy's grace.
	DefaultQuiet = 30 * time.Second
	// DefaultLifeQuiet is the pause that lets a tunnel past MaxLife close.
	// Nothing waits on that close, so it is longer than DefaultQuiet; the
	// tunnel is closed outright at MaxLife+Idle.
	DefaultLifeQuiet = 2 * time.Minute
	// DefaultTick is how often a tunnel checks its rules.
	DefaultTick = 500 * time.Millisecond
)

// Close reasons a Stats carries.
const (
	// ReasonEnded: both directions finished on their own.
	ReasonEnded = "ended"
	// ReasonIdle: no byte crossed for Limits.Idle.
	ReasonIdle = "idle"
	// ReasonLifetime: the tunnel outlived Limits.MaxLife (closed after
	// Limits.LifeQuiet with no byte, or at MaxLife+Idle).
	ReasonLifetime = "lifetime"
	// ReasonStopped: Limits.Stop reported true and no byte crossed for
	// Limits.Quiet.
	ReasonStopped = "stopped"
	// ReasonClosed: Tunnel.Close was called (the owner's shutdown grace ran
	// out).
	ReasonClosed = "closed"
	// ReasonRefused: Limits.Refuse reported true, and the tunnel then paused
	// for Limits.Quiet or stayed refused for that long.
	ReasonRefused = "refused"
)

// Limits bounds one tunnel. A zero field takes its default.
type Limits struct {
	// Idle closes the tunnel when no byte has crossed either way for this
	// long.
	Idle time.Duration
	// MaxLife winds the tunnel down once it is this old, and closes it
	// outright at MaxLife+Idle.
	MaxLife time.Duration
	// Quiet is the pause, either way, that lets a draining or stopping
	// tunnel close.
	Quiet time.Duration
	// LifeQuiet is the pause, either way, that lets a tunnel past MaxLife
	// close.
	LifeQuiet time.Duration
	// Tick is how often the rules are checked.
	Tick time.Duration
	// Stop, when set, is asked on every tick: true winds the tunnel down
	// (the owner is draining or stopping).
	Stop func() bool
	// Refuse, when set, is asked on every tick: true means the owner no
	// longer allows the tunnel (a policy turned it off). The tunnel closes
	// at its next pause of Quiet, and outright once Refuse has answered
	// true on every tick for Quiet, so a busy tunnel does not outlive the
	// change; an answer of false starts the count again.
	Refuse func() bool
	// Now is the clock (tests); nil is time.Now.
	Now func() time.Time
}

// withDefaults fills the zero fields.
func (l Limits) withDefaults() Limits {
	if l.Idle <= 0 {
		l.Idle = DefaultIdle
	}
	if l.MaxLife <= 0 {
		l.MaxLife = DefaultMaxLife
	}
	if l.Quiet <= 0 {
		l.Quiet = DefaultQuiet
	}
	if l.LifeQuiet <= 0 {
		l.LifeQuiet = DefaultLifeQuiet
	}
	if l.Tick <= 0 {
		l.Tick = DefaultTick
	}
	if l.Now == nil {
		l.Now = time.Now
	}
	return l
}

// Stats is what a finished tunnel carried and why it closed.
type Stats struct {
	// Sent counts client -> upstream bytes, Received upstream -> client.
	Sent, Received int64
	// Reason is one of the Reason* constants.
	Reason string
}

// Decision is the verdict of the rules at one moment.
type Decision struct {
	// Close reports that the tunnel must close now; Reason says why.
	Close  bool
	Reason string
}

// Facts are the times a decision reads.
type Facts struct {
	// Now, Start, LastUp (the last client -> upstream byte) and LastDown
	// (the last upstream -> client byte). A zero LastUp or LastDown means
	// no byte has crossed that way yet.
	Now, Start, LastUp, LastDown time.Time
	// Stopping is Limits.Stop's answer.
	Stopping bool
	// RefusedSince is when Limits.Refuse began answering true without a
	// break; zero while it answers false (or is unset).
	RefusedSince time.Time
	// Busy reports a write still in progress (a slow reader on the other
	// end): the last byte was read but has not been delivered, so the tunnel
	// is not quiet whatever the times say.
	Busy bool
}

// Decide applies the rules, top to bottom, to one moment. It is pure, so
// every row is a table test.
func Decide(l Limits, f Facts) Decision {
	l = l.withDefaults()
	last := f.Start
	if f.LastUp.After(last) {
		last = f.LastUp
	}
	if f.LastDown.After(last) {
		last = f.LastDown
	}
	quietFor := f.Now.Sub(last)
	age := f.Now.Sub(f.Start)
	// The same pause in both directions: the pipe cannot tell a response
	// that has ended from one that is pausing, nor a request waiting for its
	// answer from a client between requests.
	quiet := !f.Busy && quietFor >= l.Quiet
	lifeQuiet := !f.Busy && quietFor >= l.LifeQuiet
	switch {
	case quietFor >= l.Idle:
		return Decision{Close: true, Reason: ReasonIdle}
	case age >= l.MaxLife+l.Idle:
		return Decision{Close: true, Reason: ReasonLifetime}
	case !f.RefusedSince.IsZero() && (quiet || f.Now.Sub(f.RefusedSince) >= l.Quiet):
		return Decision{Close: true, Reason: ReasonRefused}
	case f.Stopping && quiet:
		return Decision{Close: true, Reason: ReasonStopped}
	case age >= l.MaxLife && lifeQuiet:
		return Decision{Close: true, Reason: ReasonLifetime}
	}
	return Decision{}
}

// Tunnel is one running pipe. Close ends it early (an owner whose shutdown
// grace ran out); it is safe to call at any time and more than once.
type Tunnel struct {
	client, upstream net.Conn
	lim              Limits
	start            time.Time
	lastUp, lastDown atomic.Int64 // unix nanoseconds, 0 = none yet
	writing          atomic.Int32 // writes in progress, both directions
	sent, received   atomic.Int64
	closeOnce        sync.Once
	reason           atomic.Value // string
	done             chan struct{}
}

// New prepares a tunnel between client and upstream; Run starts it.
func New(client, upstream net.Conn, lim Limits) *Tunnel {
	lim = lim.withDefaults()
	return &Tunnel{client: client, upstream: upstream, lim: lim, start: lim.Now(), done: make(chan struct{})}
}

// Pipe runs a tunnel between client and upstream to its end and closes both
// connections.
func Pipe(client, upstream net.Conn, lim Limits) Stats {
	return New(client, upstream, lim).Run()
}

// AddSent counts client -> upstream bytes the caller forwarded before Run
// (bytes the HTTP server had already buffered).
func (t *Tunnel) AddSent(n int64) {
	if n > 0 {
		t.sent.Add(n)
		t.lastUp.Store(t.lim.Now().UnixNano())
	}
}

// Close ends the tunnel now (both connections are closed).
func (t *Tunnel) Close() { t.closeWith(ReasonClosed) }

// closeWith closes both connections once, keeping the first reason.
func (t *Tunnel) closeWith(reason string) {
	t.closeOnce.Do(func() {
		t.reason.Store(reason)
		_ = t.client.Close()
		_ = t.upstream.Close()
	})
}

// Run copies both ways until both directions end or a rule closes the
// tunnel, then closes both connections and reports what crossed.
func (t *Tunnel) Run() Stats {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		t.copy(t.upstream, t.client, &t.sent, &t.lastUp)
	}()
	go func() {
		defer wg.Done()
		t.copy(t.client, t.upstream, &t.received, &t.lastDown)
	}()
	go t.watch()
	wg.Wait()
	close(t.done)
	t.closeWith(ReasonEnded)
	reason, _ := t.reason.Load().(string)
	return Stats{Sent: t.sent.Load(), Received: t.received.Load(), Reason: reason}
}

// watch checks the rules every tick until the copies end.
func (t *Tunnel) watch() {
	tick := time.NewTicker(t.lim.Tick)
	defer tick.Stop()
	var refusedSince time.Time
	for {
		select {
		case <-t.done:
			return
		case <-tick.C:
		}
		f := Facts{Now: t.lim.Now(), Start: t.start}
		if n := t.lastUp.Load(); n != 0 {
			f.LastUp = time.Unix(0, n)
		}
		if n := t.lastDown.Load(); n != 0 {
			f.LastDown = time.Unix(0, n)
		}
		if t.lim.Stop != nil {
			f.Stopping = t.lim.Stop()
		}
		if t.lim.Refuse != nil {
			switch {
			case !t.lim.Refuse():
				refusedSince = time.Time{}
			case refusedSince.IsZero():
				refusedSince = f.Now
			}
			f.RefusedSince = refusedSince
		}
		f.Busy = t.writing.Load() > 0
		if d := Decide(t.lim, f); d.Close {
			t.closeWith(d.Reason)
			return
		}
	}
}

// copy moves src -> dst, counting bytes and stamping the time of each read
// and of each delivered write (a write still in progress counts as busy),
// then half-closes dst's write side so the other direction can finish.
func (t *Tunnel) copy(dst, src net.Conn, count, last *atomic.Int64) {
	buf := make([]byte, 32<<10)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			last.Store(t.lim.Now().UnixNano())
			t.writing.Add(1)
			m, werr := dst.Write(buf[:n])
			last.Store(t.lim.Now().UnixNano())
			t.writing.Add(-1)
			count.Add(int64(m))
			if werr != nil {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	closeWrite(dst)
}

// closeWrite half-closes a connection's write side where it can, so the
// other direction can finish; otherwise it closes it.
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}
