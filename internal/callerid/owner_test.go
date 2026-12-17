package callerid

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// TestFindClientEnd: one case per ClientEnd value, plus the TIME_WAIT
// shadow of an earlier connection on the same ends.
func TestFindClientEnd(t *testing.T) {
	client := netip.MustParseAddrPort("127.0.0.1:50000")
	server := netip.MustParseAddrPort("127.0.0.1:8081")
	serverRow := EndRow{Local: server, Remote: client, UID: 1000, Owned: true}
	owned := EndRow{Local: client, Remote: server, UID: 1001, Owned: true}
	ownerless := EndRow{Local: client, Remote: server, UID: 0}
	other := EndRow{Local: netip.MustParseAddrPort("127.0.0.1:50001"), Remote: server, UID: 1002, Owned: true}
	cases := []struct {
		name    string
		rows    []EndRow
		want    ClientEnd
		wantUID int
	}{
		{"owned client end", []EndRow{other, serverRow, owned}, EndOwned, 1001},
		{"owned beats an ownerless row on the same ends", []EndRow{ownerless, owned, serverRow}, EndOwned, 1001},
		{"closed after sending: ownerless", []EndRow{serverRow, ownerless}, EndOwnerless, 0},
		{"only the listener's end: foreign stack", []EndRow{other, serverRow}, EndForeign, 0},
		{"neither end: gone", []EndRow{other}, EndGone, 0},
		{"empty table: gone", nil, EndGone, 0},
	}
	for _, tc := range cases {
		row, end := FindClientEnd(tc.rows, client, server)
		if end != tc.want || row.UID != tc.wantUID {
			t.Errorf("%s: end %v uid %d, want %v uid %d", tc.name, end, row.UID, tc.want, tc.wantUID)
		}
	}
	// An IPv4-mapped address on either side matches the plain one.
	mapped := netip.AddrPortFrom(netip.MustParseAddr("::ffff:127.0.0.1"), 50000)
	if _, end := FindClientEnd([]EndRow{owned}, mapped, server); end != EndOwned {
		t.Fatalf("mapped client: %v", end)
	}
	if r, ok := FindServerEnd([]EndRow{owned, serverRow}, client, server); !ok || r.UID != 1000 {
		t.Fatalf("server end: %+v %v", r, ok)
	}
	if _, ok := FindServerEnd([]EndRow{owned}, client, server); ok {
		t.Fatal("server end found in a table without it")
	}
}

// TestRowsFromProcNetTCP: an inode marks an owned row.
func TestRowsFromProcNetTCP(t *testing.T) {
	rows := RowsFromProcNetTCP([]Socket{{UID: 1000, Inode: 7}, {UID: 0, Inode: 0}})
	if len(rows) != 2 || !rows[0].Owned || rows[0].UID != 1000 || rows[1].Owned {
		t.Fatalf("rows = %+v", rows)
	}
}

// pcbItem builds one PCB's run of records as xnu writes it: xinpcb_n,
// xsocket_n, and filler records for the socket buffers, stats and tcpcb.
func pcbItem(t *testing.T, local, remote netip.AddrPort, uid uint32, family, proto int32, attached bool) []byte {
	t.Helper()
	inp := make([]byte, 104)
	binary.LittleEndian.PutUint32(inp[0:], 104)
	binary.LittleEndian.PutUint32(inp[4:], xsoInpcb)
	binary.BigEndian.PutUint16(inp[xinpFport:], remote.Port())
	binary.BigEndian.PutUint16(inp[xinpLport:], local.Port())
	if local.Addr().Is4() {
		inp[xinpVflag] = inpIPv4
		l, r := local.Addr().As4(), remote.Addr().As4()
		copy(inp[xinpLaddr+12:], l[:])
		copy(inp[xinpFaddr+12:], r[:])
	} else {
		inp[xinpVflag] = inpIPv6
		l, r := local.Addr().As16(), remote.Addr().As16()
		copy(inp[xinpLaddr:], l[:])
		copy(inp[xinpFaddr:], r[:])
	}
	so := make([]byte, 104)
	binary.LittleEndian.PutUint32(so[0:], 104)
	binary.LittleEndian.PutUint32(so[4:], xsoSocket)
	if attached {
		binary.LittleEndian.PutUint64(so[xsoSo:], 0xdeadbeef)
	}
	binary.LittleEndian.PutUint32(so[xsoProtocol:], uint32(proto)) //nolint:gosec // G115: test fixture
	binary.LittleEndian.PutUint32(so[xsoFamily:], uint32(family))  //nolint:gosec // G115: test fixture
	binary.LittleEndian.PutUint32(so[xsoUID:], uid)
	out := make([]byte, 0, len(inp)+len(so))
	out = append(append(out, inp...), so...)
	for _, k := range []uint32{0x002, 0x004, 0x008, 0x020} {
		// 36 bytes, padded to 40: the 8-byte rounding between records.
		f := make([]byte, 40)
		binary.LittleEndian.PutUint32(f[0:], 36)
		binary.LittleEndian.PutUint32(f[4:], k)
		out = append(out, f...)
	}
	return out
}

func pcbGen() []byte {
	g := make([]byte, xinpgenLen)
	binary.LittleEndian.PutUint32(g[0:], xinpgenLen)
	return g
}

// TestParsePCBListN: a synthetic buffer in xnu's layout, IPv4 and IPv6,
// with the rows that must not become rows (UDP-shaped, no Internet family).
func TestParsePCBListN(t *testing.T) {
	c4 := netip.MustParseAddrPort("127.0.0.1:50000")
	s4 := netip.MustParseAddrPort("127.0.0.1:8081")
	c6 := netip.MustParseAddrPort("[::1]:50001")
	s6 := netip.MustParseAddrPort("[::1]:8081")
	buf := pcbGen()
	buf = append(buf, pcbItem(t, c4, s4, 501, afInet, ipprotoTCP, true)...)
	buf = append(buf, pcbItem(t, s4, c4, 502, afInet, ipprotoTCP, true)...)
	buf = append(buf, pcbItem(t, c6, s6, 503, afInet6, ipprotoTCP, true)...)
	d6 := netip.MustParseAddrPort("[::1]:50002")
	buf = append(buf, pcbItem(t, c4, s4, 504, afInet, 17, true)...)         // not TCP
	buf = append(buf, pcbItem(t, c4, s4, 505, 1, ipprotoTCP, true)...)      // AF_UNIX
	buf = append(buf, pcbItem(t, d6, s6, 0, afInet6, ipprotoTCP, false)...) // no socket attached
	buf = append(buf, pcbGen()...)
	rows, err := ParsePCBListN(buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("rows = %+v", rows)
	}
	if r, end := FindClientEnd(rows, c4, s4); end != EndOwned || r.UID != 501 {
		t.Fatalf("v4 client end %+v %v", r, end)
	}
	if r, ok := FindServerEnd(rows, c4, s4); !ok || r.UID != 502 {
		t.Fatalf("v4 server end %+v %v", r, ok)
	}
	if r, end := FindClientEnd(rows, c6, s6); end != EndOwned || r.UID != 503 {
		t.Fatalf("v6 client end %+v %v", r, end)
	}
	if _, end := FindClientEnd(rows, d6, s6); end != EndOwnerless {
		t.Fatalf("detached socket: %v", end)
	}
	for _, bad := range [][]byte{nil, make([]byte, 10), append([]byte{1, 0, 0, 0}, make([]byte, 30)...)} {
		if _, err := ParsePCBListN(bad); err == nil {
			t.Errorf("accepted %d bytes of garbage", len(bad))
		}
	}
	// A record that claims more than the buffer holds stops the walk.
	trunc := append(pcbGen(), pcbItem(t, c4, s4, 501, afInet, ipprotoTCP, true)[:120]...)
	if _, err := ParsePCBListN(trunc); err == nil {
		t.Fatal("a truncated record was accepted")
	}
}
