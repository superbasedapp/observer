//go:build linux

package peerproc

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashauth"
)

// procTCPLine renders one /proc/net/tcp row (IPv4, the kernel's byte order).
func procTCPLine(i int, local, remote netip.AddrPort, uid int, inode uint64) string {
	hex := func(ap netip.AddrPort) string {
		b := ap.Addr().As4()
		return fmt.Sprintf("%02X%02X%02X%02X:%04X", b[3], b[2], b[1], b[0], ap.Port())
	}
	return fmt.Sprintf("%4d: %s %s 01 00000000:00000000 00:00000000 00000000 %5d        0 %d 1 0000000000000000 20 4 30 10 -1",
		i, hex(local), hex(remote), uid, inode)
}

// withProcNetTCP points procRoot at a tree whose /proc/self/net/tcp holds
// lines (no file at all when lines is nil).
func withProcNetTCP(t *testing.T, lines []string) {
	t.Helper()
	root := t.TempDir()
	if lines != nil {
		dir := filepath.Join(root, "self", "net")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		body := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" + strings.Join(lines, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(dir, "tcp"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
}

// TestOwnerLinuxTable: one case per answer the Linux table can give.
func TestOwnerLinuxTable(t *testing.T) {
	client := netip.MustParseAddrPort("127.0.0.1:50000")
	server := netip.MustParseAddrPort("127.0.0.1:8081")
	me := os.Geteuid()
	other := me + 1
	srvRow := procTCPLine(0, server, client, me, 100)
	cases := []struct {
		name  string
		lines []string
		owner dashauth.Owner
		cause dashauth.Cause
		uid   int
	}{
		{"this account's socket", []string{srvRow, procTCPLine(1, client, server, me, 101)}, dashauth.OwnerSame, "", me},
		{"another account's socket", []string{srvRow, procTCPLine(1, client, server, other, 101)}, dashauth.OwnerOther, "", other},
		{"root's socket (the WSL2 relay)", []string{srvRow, procTCPLine(1, client, server, 0, 101)}, dashauth.OwnerPrivileged, "", 0},
		{"closed after sending: no inode", []string{srvRow, procTCPLine(1, client, server, 0, 0)}, dashauth.OwnerUnknown, dashauth.CauseOwnerless, -1},
		{"only the daemon's end: another network stack", []string{srvRow}, dashauth.OwnerUnknown, dashauth.CauseForeign, -1},
		{"neither end listed", []string{}, dashauth.OwnerUnknown, dashauth.CauseGone, -1},
		{"no table", nil, dashauth.OwnerUnknown, dashauth.CauseUnreadable, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if me == 0 && tc.owner == dashauth.OwnerPrivileged {
				t.Skip("a root test process sees root as itself")
			}
			withProcNetTCP(t, tc.lines)
			p := owner(client, server)
			if p.Owner != tc.owner || p.Cause != tc.cause {
				t.Fatalf("owner = %+v, want %v / %q", p, tc.owner, tc.cause)
			}
			if tc.uid >= 0 && p.Account.UID != tc.uid {
				t.Fatalf("account = %+v, want uid %d", p.Account, tc.uid)
			}
			if tc.owner == dashauth.OwnerUnknown && p.Detail == "" {
				t.Fatal("an unknown owner without a detail")
			}
		})
	}
}
