package listenhandover

import (
	"errors"
	"fmt"
	"net"
	"sync"
)

// Resumable is a listener whose socket can be closed and bound again while
// the server that accepts from it keeps running (operator ruling L-495,
// 2026-12-15: the restart on a platform with no in-place re-exec).
//
// A daemon that cannot pass its socket across an execve (native Windows)
// restarts by starting a second copy of itself, which binds the ports the
// first one gives up. Suspend closes the socket, so that copy can bind the
// address; Accept then waits instead of failing, so the server around it
// neither ends nor logs an error. Resume binds the address again, for a
// restart that did not take: the first daemon goes on serving as before.
// Connections the server accepted before Suspend are not touched; they
// finish on this process.
//
// Close ends the listener for good, suspended or not.
type Resumable struct {
	network, addr string
	listen        func(network, addr string) (net.Listener, error)

	mu        sync.Mutex
	cur       net.Listener
	suspended chan struct{} // closed by Resume; a fresh one by Suspend
	closed    chan struct{}
	closeOnce sync.Once
	bound     net.Addr
}

// NewResumable wraps ln, which listens on network at the address it was
// bound with; Resume binds that address again.
func NewResumable(ln net.Listener, network, addr string) *Resumable {
	return newResumable(ln, network, addr, net.Listen)
}

// NewResumableFunc wraps ln; Resume binds again through rebind, for an
// endpoint that is not a plain network address (a named pipe or a unix
// socket with its own access rules) or a bind with its own checks.
func NewResumableFunc(ln net.Listener, rebind func() (net.Listener, error)) *Resumable {
	return newResumable(ln, "", "", func(string, string) (net.Listener, error) { return rebind() })
}

func newResumable(ln net.Listener, network, addr string, listen func(network, addr string) (net.Listener, error)) *Resumable {
	resumed := make(chan struct{})
	close(resumed)
	return &Resumable{
		network: network, addr: addr, listen: listen,
		cur: ln, suspended: resumed, closed: make(chan struct{}), bound: ln.Addr(),
	}
}

// ErrNotSuspended is returned by Resume on a listener that is serving.
var ErrNotSuspended = errors.New("listenhandover: the listener is not suspended")

// Suspend closes the socket. Accept waits until Resume or Close. Suspending
// a suspended or closed listener does nothing.
func (r *Resumable) Suspend() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur == nil || r.isClosed() {
		return nil
	}
	ln := r.cur
	r.cur = nil
	r.suspended = make(chan struct{})
	if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return fmt.Errorf("listenhandover.Suspend: %w", err)
	}
	return nil
}

// Resume binds the address again and wakes a waiting Accept. It fails, and
// the listener stays suspended, when the address cannot be bound (another
// process holds it).
func (r *Resumable) Resume() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.isClosed() {
		return net.ErrClosed
	}
	if r.cur != nil {
		return ErrNotSuspended
	}
	ln, err := r.listen(r.network, r.addr)
	if err != nil {
		return fmt.Errorf("listenhandover.Resume: %w", err)
	}
	r.cur = ln
	close(r.suspended)
	return nil
}

// Suspended reports whether the socket is closed for a restart.
func (r *Resumable) Suspended() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cur == nil && !r.isClosed()
}

// Accept accepts the next connection; while suspended it waits for Resume
// or Close.
func (r *Resumable) Accept() (net.Conn, error) {
	for {
		r.mu.Lock()
		ln, wake := r.cur, r.suspended
		r.mu.Unlock()
		if ln == nil {
			select {
			case <-wake:
				continue
			case <-r.closed:
				return nil, net.ErrClosed
			}
		}
		c, err := ln.Accept()
		if err == nil {
			return c, nil
		}
		r.mu.Lock()
		swapped := r.cur != ln
		r.mu.Unlock()
		if swapped && !r.isClosed() {
			// Suspend closed the socket under this Accept: wait, as a
			// suspended listener does.
			continue
		}
		return nil, err
	}
}

// Close closes the listener for good and ends a waiting Accept.
func (r *Resumable) Close() error {
	r.closeOnce.Do(func() { close(r.closed) })
	r.mu.Lock()
	ln := r.cur
	r.cur = nil
	r.mu.Unlock()
	if ln == nil {
		return nil
	}
	return ln.Close()
}

// Closed reports whether Close ended the listener for good.
func (r *Resumable) Closed() bool { return r.isClosed() }

// Addr is the address the listener was first bound at.
func (r *Resumable) Addr() net.Addr { return r.bound }

func (r *Resumable) isClosed() bool {
	select {
	case <-r.closed:
		return true
	default:
		return false
	}
}
