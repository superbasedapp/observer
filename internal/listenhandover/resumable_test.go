package listenhandover

import (
	"errors"
	"net"
	"testing"
	"time"
)

// TestResumableSuspendFreesTheAddress pins the restart the listener exists
// for (L-495): Suspend closes the socket, so another listener can bind the
// address, and Accept waits meanwhile instead of failing; Resume, once that
// listener is gone, binds it again and Accept serves.
func TestResumableSuspendFreesTheAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	r := NewResumable(ln, "tcp", addr)
	defer func() { _ = r.Close() }()

	accepted := make(chan error, 4)
	go func() {
		for {
			c, err := r.Accept()
			if err != nil {
				accepted <- err
				return
			}
			_ = c.Close()
			accepted <- nil
		}
	}()

	dial := func() error {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	if err := dial(); err != nil {
		t.Fatalf("dial before suspend: %v", err)
	}
	if err := <-accepted; err != nil {
		t.Fatalf("accept before suspend: %v", err)
	}

	if err := r.Suspend(); err != nil {
		t.Fatalf("Suspend: %v", err)
	}
	if !r.Suspended() {
		t.Fatal("Suspended() = false after Suspend")
	}
	// The address is free: a second process could take it.
	other, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("bind after suspend: %v", err)
	}
	// Resume cannot take it while the other holds it, and stays suspended.
	if err := r.Resume(); err == nil {
		t.Fatal("Resume succeeded while another listener held the address")
	}
	if !r.Suspended() {
		t.Fatal("a failed Resume left the listener not suspended")
	}
	select {
	case err := <-accepted:
		t.Fatalf("Accept returned while suspended: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	_ = other.Close()

	if err := r.Resume(); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if err := r.Resume(); !errors.Is(err, ErrNotSuspended) {
		t.Fatalf("second Resume: %v, want ErrNotSuspended", err)
	}
	if err := dial(); err != nil {
		t.Fatalf("dial after resume: %v", err)
	}
	if err := <-accepted; err != nil {
		t.Fatalf("accept after resume: %v", err)
	}
	if r.Addr().String() != addr {
		t.Fatalf("Addr = %s, want %s", r.Addr(), addr)
	}
}

// TestResumableCloseEndsASuspendedAccept: Close ends a waiting Accept with
// net.ErrClosed, and a closed listener neither suspends nor resumes.
func TestResumableCloseEndsASuspendedAccept(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := NewResumable(ln, "tcp", ln.Addr().String())
	if err := r.Suspend(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := r.Accept()
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Accept after Close: %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not end on Close")
	}
	if err := r.Resume(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Resume after Close: %v, want net.ErrClosed", err)
	}
	if err := r.Suspend(); err != nil {
		t.Fatalf("Suspend after Close: %v", err)
	}
	if r.Suspended() {
		t.Fatal("a closed listener reports suspended")
	}
}

// TestResumableSuspendUnderAccept: a Suspend while Accept waits in the
// socket keeps Accept waiting (the server around it must not end).
func TestResumableSuspendUnderAccept(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	r := NewResumable(ln, "tcp", addr)
	defer func() { _ = r.Close() }()
	done := make(chan error, 1)
	go func() {
		c, err := r.Accept()
		if c != nil {
			_ = c.Close()
		}
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := r.Suspend(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		t.Fatalf("Accept returned on Suspend: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if err := r.Resume(); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Accept after resume: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not serve after Resume")
	}
}

// TestResumableFuncRebindsThroughItsFunction pins NewResumableFunc (L-495,
// the daemon's listener seam): Resume binds again through the given
// function, not a plain network address, and Closed reports a Close.
func TestResumableFuncRebindsThroughItsFunction(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	rebinds := 0
	r := NewResumableFunc(ln, func() (net.Listener, error) {
		rebinds++
		return net.Listen("tcp", addr)
	})
	if r.Closed() || r.Suspended() {
		t.Fatal("a new listener reads closed or suspended")
	}
	if err := r.Suspend(); err != nil {
		t.Fatal(err)
	}
	if err := r.Resume(); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if rebinds != 1 {
		t.Fatalf("rebinds = %d, want 1 (through the function)", rebinds)
	}
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial after Resume: %v", err)
	}
	_ = c.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if !r.Closed() {
		t.Fatal("Closed() = false after Close")
	}
	if err := r.Resume(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Resume after Close = %v, want net.ErrClosed", err)
	}
}
