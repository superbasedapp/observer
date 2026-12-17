//go:build !linux

package secassessreplay

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
)

// Off Linux no box is ever made (the platform check refuses), so these are the
// plain forms of the functions in shared_linux.go: a link or a special file is
// still refused, and the read is still bounded.

// readShared reads at most max bytes of the regular file name in dir.
func readShared(dir, name string, max int64) (string, bool) {
	p := filepath.Join(dir, name)
	if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	f, err := os.Open(p) //nolint:gosec // see above
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	b, _ := io.ReadAll(io.LimitReader(f, max))
	return string(b), true
}

// dialBox connects to the box's socket.
func (s *Session) dialBox(ctx context.Context) (net.Conn, error) {
	return s.dialSocket(ctx, SocketFile)
}

// dialSocket is dialBox for the socket of one app (SocketName).
func (s *Session) dialSocket(ctx context.Context, name string) (net.Conn, error) {
	p := s.sockPathOf(name)
	if fi, err := os.Lstat(p); err != nil || fi.Mode()&os.ModeSocket == 0 {
		return nil, errors.New("the box's socket name is not a socket")
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", p)
}
