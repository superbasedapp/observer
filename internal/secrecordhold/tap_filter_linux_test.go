//go:build linux

package secrecordhold

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

// runBPF interprets the classic BPF subset Filter uses, so the filter is
// tested without a socket: it returns the program's verdict (0 drops).
func runBPF(t *testing.T, prog []unix.SockFilter, pkt []byte, pktType uint32) uint32 {
	t.Helper()
	var a, x uint32
	load := func(off uint32, size int) (uint32, bool) {
		if int(off)+size > len(pkt) {
			return 0, false
		}
		switch size {
		case 1:
			return uint32(pkt[off]), true
		case 2:
			return uint32(binary.BigEndian.Uint16(pkt[off:])), true
		}
		return binary.BigEndian.Uint32(pkt[off:]), true
	}
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			if in.K == skfAdOff+skfAdPktType {
				a = pktType
				continue
			}
			v, ok := load(in.K, 4)
			if !ok {
				return 0
			}
			a = v
		case unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, unix.BPF_LD | unix.BPF_B | unix.BPF_ABS:
			size := 2
			if in.Code&0x18 == unix.BPF_B {
				size = 1
			}
			v, ok := load(in.K, size)
			if !ok {
				return 0
			}
			a = v
		case unix.BPF_LD | unix.BPF_H | unix.BPF_IND:
			v, ok := load(x+in.K, 2)
			if !ok {
				return 0
			}
			a = v
		case unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH:
			v, ok := load(in.K, 1)
			if !ok {
				return 0
			}
			x = (v & 0xf) * 4
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if a == in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			if a&in.K != 0 {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JA:
			pc += int(in.K)
		case unix.BPF_RET | unix.BPF_K:
			return in.K
		default:
			t.Fatalf("instruction %d: code %#x is not one the test knows", pc, in.Code)
		}
	}
	t.Fatal("the program ended without a verdict")
	return 0
}

func tcp4(sport, dport uint16, frag uint16) []byte {
	f := make([]byte, 14+20+20)
	binary.BigEndian.PutUint16(f[12:], 0x0800)
	f[14] = 0x45
	binary.BigEndian.PutUint16(f[20:], frag)
	f[23] = 6
	binary.BigEndian.PutUint16(f[34:], sport)
	binary.BigEndian.PutUint16(f[36:], dport)
	return f
}

func tcp6(sport, dport uint16) []byte {
	f := make([]byte, 14+40+20)
	binary.BigEndian.PutUint16(f[12:], 0x86dd)
	f[14] = 0x60
	f[20] = 6
	binary.BigEndian.PutUint16(f[54:], sport)
	binary.BigEndian.PutUint16(f[56:], dport)
	return f
}

// TestFilterRules is the table of what the kernel filter lets through.
func TestFilterRules(t *testing.T) {
	prog := Filter([]uint16{8080, 8443})
	udp := tcp4(40000, 8080, 0)
	udp[23] = 17
	arp := make([]byte, 60)
	binary.BigEndian.PutUint16(arp[12:], 0x0806)
	v4opts := tcp4(40000, 8080, 0)
	v4opts[14] = 0x46 // a header with options: the ports move four bytes
	v4opts = append(v4opts[:34], append([]byte{0, 0, 0, 0}, v4opts[34:]...)...)
	rows := []struct {
		name string
		pkt  []byte
		typ  uint32
		want bool
	}{
		{"v4 request to the app", tcp4(40000, 8080, 0), unix.PACKET_OUTGOING, true},
		{"v4 answer from the app", tcp4(8080, 40000, 0), unix.PACKET_OUTGOING, true},
		{"v4 second port", tcp4(40000, 8443, 0), unix.PACKET_OUTGOING, true},
		{"v4 with header options", v4opts, unix.PACKET_OUTGOING, true},
		{"v6 request", tcp6(40000, 8080), unix.PACKET_OUTGOING, true},
		{"v6 answer", tcp6(8443, 40000), unix.PACKET_OUTGOING, true},
		{"model proxy port", tcp4(40000, 8820, 0), unix.PACKET_OUTGOING, false},
		{"model proxy answer", tcp4(8820, 40000, 0), unix.PACKET_OUTGOING, false},
		{"v6 model proxy", tcp6(40000, 8820), unix.PACKET_OUTGOING, false},
		{"the incoming copy", tcp4(40000, 8080, 0), unix.PACKET_HOST, false},
		{"a later fragment", tcp4(40000, 8080, 0x0010), unix.PACKET_OUTGOING, false},
		{"udp", udp, unix.PACKET_OUTGOING, false},
		{"arp", arp, unix.PACKET_OUTGOING, false},
		{"too short", make([]byte, 20), unix.PACKET_OUTGOING, false},
	}
	for _, r := range rows {
		got := runBPF(t, prog, r.pkt, r.typ) != 0
		if got != r.want {
			t.Errorf("%s: accepted=%v, want %v", r.name, got, r.want)
		}
	}
}
