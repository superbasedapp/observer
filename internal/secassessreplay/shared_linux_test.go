//go:build linux

package secassessreplay

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// listenUnix listens on a unix socket at path and reports every connection it
// accepts.
func listenUnix(t *testing.T, path string) <-chan struct{} {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan struct{}, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			got <- struct{}{}
			_ = c.Close()
		}
	}()
	return got
}

// TestDialBoxRefusesALinkedSocket: the shared folder is the app's to write, so
// the app can turn the box's socket name into a link to another socket of the
// machine. The host must not dial through it, and must still dial a real socket.
func TestDialBoxRefusesALinkedSocket(t *testing.T) {
	root := t.TempDir()
	share := filepath.Join(root, "share")
	if err := os.Mkdir(share, 0o700); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "other.sock")
	otherGot := listenUnix(t, other)
	s := &Session{share: share}

	if err := os.Symlink(other, filepath.Join(share, SocketFile)); err != nil {
		t.Fatal(err)
	}
	if c, err := s.dialBox(context.Background()); err == nil {
		_ = c.Close()
		t.Fatal("the host dialled a socket the box's name only linked to")
	}
	select {
	case <-otherGot:
		t.Fatal("the other socket was reached through the link")
	case <-time.After(200 * time.Millisecond):
	}

	if err := os.Remove(filepath.Join(share, SocketFile)); err != nil {
		t.Fatal(err)
	}
	ownGot := listenUnix(t, filepath.Join(share, SocketFile))
	c, err := s.dialBox(context.Background())
	if err != nil {
		t.Fatalf("a real socket in the shared folder was refused: %v", err)
	}
	_ = c.Close()
	select {
	case <-ownGot:
	case <-time.After(2 * time.Second):
		t.Fatal("the box's own socket was not reached")
	}
}

// TestReadSharedRefusesLinksAndPipes: the app can make any name of the shared
// folder a link to a file of the machine, a pipe that never ends or a huge file.
// None of that may be read through, block the host or fill its memory.
func TestReadSharedRefusesLinksAndPipes(t *testing.T) {
	root := t.TempDir()
	share := filepath.Join(root, "share")
	if err := os.Mkdir(share, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(root, "secret.txt")
	if err := os.WriteFile(secret, []byte("a line of another file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Session{share: share}

	if err := os.Symlink(secret, filepath.Join(share, AppErrFile)); err != nil {
		t.Fatal(err)
	}
	if got := s.firstLine(); got != "" {
		t.Errorf("a link in the shared folder was read through: %q", got)
	}

	if err := syscall.Mkfifo(filepath.Join(share, AppOutFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(share, StateFile), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { done <- s.firstLine() + s.readState() }()
	select {
	case got := <-done:
		if got != "" {
			t.Errorf("a pipe in the shared folder gave %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reading a pipe in the shared folder blocked the host")
	}

	if err := os.Remove(filepath.Join(share, StateFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(share, StateFile), []byte("listening\n"+strings.Repeat("x", 1<<20)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := s.readState(); !strings.HasPrefix(got, "listening") || len(got) > maxStateBytes {
		t.Errorf("a huge state file was read whole or not at all: %d bytes", len(got))
	}
}
