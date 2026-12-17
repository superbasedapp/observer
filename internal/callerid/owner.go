package callerid

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// owner.go holds the pure half of the dashboard's owner check (security
// ledger PSA-1): which account owns the client end of a local connection,
// read from the kernel's TCP table. internal/peerproc reads the table
// (Linux /proc/self/net/tcp and tcp6, macOS sysctl net.inet.tcp.pcblist_n)
// and internal/dashauth decides on the answer.

// EndRow is one TCP socket as a kernel table lists it: its two ends and the
// uid that owns it.
type EndRow struct {
	Local, Remote netip.AddrPort
	// UID owns the socket (meaningful only when Owned).
	UID int
	// Owned: the kernel ties the socket to an account. A Linux row with no
	// inode is not: a socket its process closed, which the kernel finishes
	// alone, or a TIME_WAIT entry, whose uid column reads 0 either way. A
	// macOS row is owned when a socket is attached to the PCB.
	Owned bool
}

// RowsFromProcNetTCP turns parsed /proc/net/tcp rows into owner rows.
func RowsFromProcNetTCP(socks []Socket) []EndRow {
	out := make([]EndRow, 0, len(socks))
	for _, s := range socks {
		out = append(out, EndRow{Local: s.Local, Remote: s.Remote, UID: s.UID, Owned: s.Inode != 0})
	}
	return out
}

// ClientEnd is what a kernel table says about a connection's client end.
type ClientEnd int

// The closed ClientEnd vocabulary.
const (
	// EndOwned: the client end is listed and owned (EndRow.UID).
	EndOwned ClientEnd = iota
	// EndOwnerless: the client end is listed but owned by no account: its
	// process closed it after sending.
	EndOwnerless
	// EndForeign: the listener's end is listed and the client end is not.
	// On one kernel both ends of a loopback connection are listed, so the
	// client end lives in another network stack (a Windows caller under
	// WSL2's mirrored networking), or it was reset a moment ago.
	EndForeign
	// EndGone: neither end is listed: the connection is gone.
	EndGone
)

// FindClientEnd returns the row of the client end of the connection from
// client to server (both as the daemon saw them) and what it says. A row
// is returned only for EndOwned and EndOwnerless; for EndOwned an owned
// row wins over an ownerless one with the same ends (a TIME_WAIT entry of
// an earlier connection that reused the port).
func FindClientEnd(rows []EndRow, client, server netip.AddrPort) (EndRow, ClientEnd) {
	c, s := unmap(client), unmap(server)
	var ownerless *EndRow
	serverListed := false
	for i := range rows {
		r := rows[i]
		local, remote := unmap(r.Local), unmap(r.Remote)
		switch {
		case local == c && remote == s && r.Owned:
			return r, EndOwned
		case local == c && remote == s:
			if ownerless == nil {
				ownerless = &rows[i]
			}
		case local == s && remote == c:
			serverListed = true
		}
	}
	if ownerless != nil {
		return *ownerless, EndOwnerless
	}
	if serverListed {
		return EndRow{}, EndForeign
	}
	return EndRow{}, EndGone
}

// FindServerEnd returns the row of the listener's end of the connection
// (local end server, remote end client), the daemon's own accepted socket.
func FindServerEnd(rows []EndRow, client, server netip.AddrPort) (EndRow, bool) {
	c, s := unmap(client), unmap(server)
	for _, r := range rows {
		if unmap(r.Local) == s && unmap(r.Remote) == c && r.Owned {
			return r, true
		}
	}
	return EndRow{}, false
}

// The record kinds of macOS's net.inet.tcp.pcblist_n (XSO_* in
// <sys/socketvar.h>).
const (
	xsoSocket = 0x001
	xsoInpcb  = 0x010
)

// Offsets inside the two records the owner check reads. Both structs are
// declared under #pragma pack(4) in xnu (bsd/netinet/in_pcb.h struct
// xinpcb_n, bsd/sys/socketvar.h struct xsocket_n), so 64-bit fields sit on
// 4-byte boundaries.
const (
	xinpFport    = 16 // u_short, network order
	xinpLport    = 18 // u_short, network order
	xinpVflag    = 44 // u_char: INP_IPV4 0x1, INP_IPV6 0x2
	xinpFaddr    = 48 // 16 bytes: in6_addr, or in_addr_4in6 (IPv4 at +12)
	xinpLaddr    = 64
	xinpMinLen   = 80
	xsoSo        = 8  // u_int64_t handle, 0 when no socket is attached
	xsoProtocol  = 36 // int
	xsoFamily    = 40 // int
	xsoUID       = 64 // uid_t
	xsoMinLen    = 68
	xinpgenLen   = 24 // struct xinpgen
	inpIPv4      = 0x1
	inpIPv6      = 0x2
	afInet       = 2
	afInet6      = 30
	ipprotoTCP   = 6
	maxPCBRecord = 1 << 16
)

// ErrPCBList is ParsePCBListN's answer for data that is not a pcblist_n
// buffer.
var ErrPCBList = errors.New("callerid: not a net.inet.tcp.pcblist_n buffer")

// ParsePCBListN parses the output of macOS's net.inet.tcp.pcblist_n sysctl
// (the records netstat reads): a struct xinpgen header, then for each PCB
// a run of records (xinpcb_n, xsocket_n, two xsockbuf_n, xsockstat_n,
// xtcpcb_n), each starting with its length and kind and padded to 8 bytes,
// then a trailing xinpgen. The walk follows each record's own length, as
// netstat does, so a record that grows in a later release is skipped
// whole. Only an xsocket_n that follows an xinpcb_n and names a TCP socket
// of an Internet family makes a row; the layout is checked again by the
// caller against the daemon's own accepted socket (peerproc).
func ParsePCBListN(data []byte) ([]EndRow, error) {
	if len(data) < xinpgenLen {
		return nil, ErrPCBList
	}
	head := binary.LittleEndian.Uint32(data[0:4])
	if head != xinpgenLen {
		return nil, ErrPCBList
	}
	var rows []EndRow
	var inp []byte
	for off := roundUp8(int(head)); off+8 <= len(data); {
		n := int(binary.LittleEndian.Uint32(data[off : off+4]))
		kind := binary.LittleEndian.Uint32(data[off+4 : off+8])
		if n <= xinpgenLen { // the trailing xinpgen
			break
		}
		if n > maxPCBRecord || off+n > len(data) {
			return rows, ErrPCBList
		}
		rec := data[off : off+n]
		switch kind {
		case xsoInpcb:
			inp = nil
			if n >= xinpMinLen {
				inp = rec
			}
		case xsoSocket:
			if inp != nil && n >= xsoMinLen {
				if row, ok := pcbRow(inp, rec); ok {
					rows = append(rows, row)
				}
			}
			inp = nil
		}
		off += roundUp8(n)
	}
	return rows, nil
}

// pcbRow builds one row from an xinpcb_n and the xsocket_n after it.
func pcbRow(inp, so []byte) (EndRow, bool) {
	family := int32(binary.LittleEndian.Uint32(so[xsoFamily : xsoFamily+4]))    //nolint:gosec // G115: a C int read as its bits
	proto := int32(binary.LittleEndian.Uint32(so[xsoProtocol : xsoProtocol+4])) //nolint:gosec // G115: a C int read as its bits
	if proto != ipprotoTCP || (family != afInet && family != afInet6) {
		return EndRow{}, false
	}
	vflag := inp[xinpVflag]
	var local, remote netip.Addr
	switch {
	case vflag&inpIPv4 != 0:
		local = netip.AddrFrom4([4]byte(inp[xinpLaddr+12 : xinpLaddr+16]))
		remote = netip.AddrFrom4([4]byte(inp[xinpFaddr+12 : xinpFaddr+16]))
	case vflag&inpIPv6 != 0:
		local = netip.AddrFrom16([16]byte(inp[xinpLaddr : xinpLaddr+16])).Unmap()
		remote = netip.AddrFrom16([16]byte(inp[xinpFaddr : xinpFaddr+16])).Unmap()
	default:
		return EndRow{}, false
	}
	lport := binary.BigEndian.Uint16(inp[xinpLport : xinpLport+2])
	fport := binary.BigEndian.Uint16(inp[xinpFport : xinpFport+2])
	attached := binary.LittleEndian.Uint64(so[xsoSo:xsoSo+8]) != 0
	return EndRow{
		Local:  netip.AddrPortFrom(local, lport),
		Remote: netip.AddrPortFrom(remote, fport),
		UID:    int(binary.LittleEndian.Uint32(so[xsoUID : xsoUID+4])),
		Owned:  attached,
	}, true
}

// roundUp8 is xnu's ROUNDUP64: n rounded up to a multiple of 8.
func roundUp8(n int) int { return (n + 7) &^ 7 }
