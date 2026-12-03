//go:build linux

package distro

import (
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// TestMain brings the loopback interface up before the smoke tests run.
// scripts/distro-smoke.sh starts the harness in a fresh network namespace
// (unshare -n), where lo exists but is down, and the daemon under test
// listens on 127.0.0.1. Doing it here with one ioctl, instead of with
// iproute2's `ip link set lo up` in the script, means the harness needs no
// package beyond Go and util-linux's unshare (L-459: the gate's boxes have
// no `ip`). It runs only when the smoke is enabled, so a plain
// `go test ./...` never touches an interface.
func TestMain(m *testing.M) {
	if os.Getenv("SBO_DISTRO_SMOKE") == "1" {
		if err := loopbackUp(); err != nil {
			fmt.Fprintf(os.Stderr, "distro smoke: bring lo up: %v\n", err)
			os.Exit(2)
		}
	}
	os.Exit(m.Run())
}

// loopbackUp sets IFF_UP on lo. It is a no-op when lo is already up, so a
// run outside a fresh namespace (where lo is up and the process may lack
// CAP_NET_ADMIN) is unaffected.
func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socket: %w", err)
	}
	defer unix.Close(fd) //nolint:errcheck // a probe socket; nothing to flush.
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return fmt.Errorf("ifreq: %w", err)
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return fmt.Errorf("SIOCGIFFLAGS: %w", err)
	}
	flags := ifr.Uint16()
	if flags&unix.IFF_UP != 0 {
		return nil
	}
	ifr.SetUint16(flags | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
		return fmt.Errorf("SIOCSIFFLAGS: %w", err)
	}
	return nil
}
