package chaos

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Mode is the fault proxy's behaviour for new and existing connections.
type Mode string

// Modes, one row each in Proxy.handle.
const (
	Pass      Mode = "pass"      // forward bytes
	Latency   Mode = "latency"   // forward, delaying every chunk by Delay each way
	Blackhole Mode = "blackhole" // accept, never forward, never answer (a partition)
	Reset     Mode = "reset"     // reset every connection, open or new
	Down      Mode = "down"      // refuse: close new connections at once
)

// Proxy is a TCP fault proxy.
type Proxy struct {
	Upstream string
	mu       sync.Mutex
	mode     Mode
	delay    time.Duration
	conns    map[net.Conn]struct{}
	ln       net.Listener
}

// NewProxy returns a passing proxy to upstream.
func NewProxy(upstream string) *Proxy {
	return &Proxy{Upstream: upstream, mode: Pass, conns: map[net.Conn]struct{}{}}
}

// Set changes the mode (and the latency for Latency). Reset and Down also
// cut every open connection, as a crash or a stopped database would.
func (p *Proxy) Set(m Mode, delay time.Duration) {
	p.mu.Lock()
	p.mode, p.delay = m, delay
	var cut []net.Conn
	if m == Reset || m == Down {
		for c := range p.conns {
			cut = append(cut, c)
		}
	}
	p.mu.Unlock()
	for _, c := range cut {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = c.Close()
	}
}

// State returns the current mode and delay.
func (p *Proxy) State() (Mode, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mode, p.delay
}

// Serve accepts on ln until ctx ends.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) error {
	p.ln = ln
	go func() { <-ctx.Done(); _ = ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go p.handle(c)
	}
}

func (p *Proxy) track(c net.Conn, on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if on {
		p.conns[c] = struct{}{}
	} else {
		delete(p.conns, c)
	}
}

func (p *Proxy) handle(c net.Conn) {
	mode, _ := p.State()
	switch mode {
	case Down, Reset:
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = c.Close()
		return
	case Blackhole:
		p.track(c, true)
		_, _ = io.Copy(io.Discard, c)
		p.track(c, false)
		_ = c.Close()
		return
	}
	up, err := net.DialTimeout("tcp", p.Upstream, 5*time.Second)
	if err != nil {
		_ = c.Close()
		return
	}
	p.track(c, true)
	p.track(up, true)
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				m, d := p.State()
				if m == Blackhole {
					continue
				}
				if m == Latency && d > 0 {
					time.Sleep(d)
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		done <- struct{}{}
	}
	go pipe(up, c)
	go pipe(c, up)
	<-done
	_ = c.Close()
	_ = up.Close()
	<-done
	p.track(c, false)
	p.track(up, false)
}

// ParseMode validates a mode name.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(s); m {
	case Pass, Latency, Blackhole, Reset, Down:
		return m, nil
	}
	return "", errors.New("chaos: mode must be pass, latency, blackhole, reset or down")
}
