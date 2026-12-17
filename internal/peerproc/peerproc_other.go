//go:build !linux && !windows && !darwin

package peerproc

import (
	"context"
	"net/netip"
	"os"

	"github.com/marmutapp/superbased-observer/internal/dashauth"
)

const supported = false

func find(context.Context, netip.AddrPort, netip.AddrPort, map[int]string) (Peer, error) {
	return Peer{SocketUID: -1}, ErrUnsupported
}

func startToken(int) (string, bool) { return "", false }

func ancestors(int) []int { return nil }

// envMarker reads no other process's environment on this platform.
func envMarker([]int, []string) (string, bool) { return "", false }

// owner has no lookup on this platform.
func owner(netip.AddrPort, netip.AddrPort) dashauth.Peer {
	return dashauth.Peer{Cause: dashauth.CauseUnsupported, Detail: "this platform offers no socket owner lookup"}
}

// selfAccount is this process's effective uid (-1 where there is none).
func selfAccount() dashauth.Account { return dashauth.UIDAccount(os.Geteuid()) }
