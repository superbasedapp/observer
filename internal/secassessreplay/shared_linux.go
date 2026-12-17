//go:build linux

package secassessreplay

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// The shared folder is mounted read-write inside the box, so every name in it
// is the app's to choose: the app can make a name a link to any file or socket
// of the machine, a pipe that never ends, or a file of any size. The host
// therefore reads the folder only through these two functions, which refuse a
// link or a special file, and bound what they read.

// readShared reads at most max bytes of the regular file name in dir. A name
// that is a link, a pipe, a device, a socket or missing reads as absent, and
// nothing here can block on it.
func readShared(dir, name string, max int64) (string, bool) {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a name in the run's own throwaway folder; links are refused by O_NOFOLLOW
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	b, _ := io.ReadAll(io.LimitReader(f, max))
	return string(b), true
}

// dialBox connects to the box's socket. The socket's name is in the shared
// folder, so the app could make it a link to another socket of the machine and
// have the host send the finding's requests there. The name is therefore opened
// without following a link, the open file is checked to be a socket, and the
// connection is made through that open file, so a swap after the check changes
// nothing.
func (s *Session) dialBox(ctx context.Context) (net.Conn, error) {
	return s.dialSocket(ctx, SocketFile)
}

// dialSocket is dialBox for the socket of one app (SocketName).
func (s *Session) dialSocket(ctx context.Context, name string) (net.Conn, error) {
	fd, err := unix.Open(s.sockPathOf(name), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return nil, errors.New("the box's socket name is not a socket")
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", "/proc/self/fd/"+strconv.Itoa(fd))
}
