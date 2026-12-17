package secrecord

import (
	"encoding/binary"
	"strconv"
	"strings"
)

// The TCP flag bits of a decoded segment.
const (
	FlagFIN = 0x01
	FlagSYN = 0x02
	FlagRST = 0x04
	FlagPSH = 0x08
	FlagACK = 0x10
)

// FrameKind says what DecodeFrame made of a frame.
type FrameKind int

// The outcomes of DecodeFrame.
const (
	// FrameTCP: a TCP segment, returned in full.
	FrameTCP FrameKind = iota
	// FrameOther: a frame that is not TCP over IPv4 or IPv6 (ARP, UDP, ICMP
	// and so on). It is not counted against the recording.
	FrameOther
	// FrameFragment: an IP fragment. Fragments are never reassembled here; the
	// kernel does not fragment loopback traffic, so one means something odd.
	FrameFragment
	// FrameMalformed: a frame too short or inconsistent to read.
	FrameMalformed
)

// Endpoint is one end of a TCP connection.
type Endpoint struct {
	// IP is the address in text form: dotted decimal, or colon hex for IPv6.
	IP   string
	Port uint16
}

// String is the endpoint as "ip:port", an IPv6 address in brackets.
func (e Endpoint) String() string {
	if strings.Contains(e.IP, ":") {
		return "[" + e.IP + "]:" + strconv.Itoa(int(e.Port))
	}
	return e.IP + ":" + strconv.Itoa(int(e.Port))
}

// Segment is one decoded TCP segment.
type Segment struct {
	Src, Dst Endpoint
	Seq      uint32
	Flags    uint8
	// Payload is the TCP payload, a slice of the frame it was decoded from.
	Payload []byte
}

const (
	etherLen   = 14
	etherIPv4  = 0x0800
	etherIPv6  = 0x86DD
	protoTCP   = 6
	protoHopBy = 0
	protoRoute = 43
	protoFrag  = 44
	protoDest  = 60
)

// DecodeFrame reads one Ethernet frame as the packet socket of a loopback
// hands it over (a 14 byte header, then IPv4 or IPv6, then TCP). It does not
// check checksums: loopback frames carry offloaded, unfinished ones.
func DecodeFrame(b []byte) (Segment, FrameKind) {
	if len(b) < etherLen {
		return Segment{}, FrameMalformed
	}
	switch binary.BigEndian.Uint16(b[12:14]) {
	case etherIPv4:
		return decodeIPv4(b[etherLen:])
	case etherIPv6:
		return decodeIPv6(b[etherLen:])
	}
	return Segment{}, FrameOther
}

func decodeIPv4(ip []byte) (Segment, FrameKind) {
	if len(ip) < 20 || ip[0]>>4 != 4 {
		return Segment{}, FrameMalformed
	}
	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 || len(ip) < ihl {
		return Segment{}, FrameMalformed
	}
	if ip[9] != protoTCP {
		return Segment{}, FrameOther
	}
	if frag := binary.BigEndian.Uint16(ip[6:8]); frag&0x2000 != 0 || frag&0x1fff != 0 {
		return Segment{}, FrameFragment
	}
	total := int(binary.BigEndian.Uint16(ip[2:4]))
	if total == 0 || total > len(ip) {
		// A segment handed over before the kernel finished it can carry a
		// length of zero; the frame itself is then the best answer.
		total = len(ip)
	}
	if total < ihl {
		return Segment{}, FrameMalformed
	}
	seg, ok := decodeTCP(ip[ihl:total])
	if !ok {
		return Segment{}, FrameMalformed
	}
	seg.Src.IP, seg.Dst.IP = fmtIPv4(ip[12:16]), fmtIPv4(ip[16:20])
	return seg, FrameTCP
}

func decodeIPv6(ip []byte) (Segment, FrameKind) {
	if len(ip) < 40 || ip[0]>>4 != 6 {
		return Segment{}, FrameMalformed
	}
	end := 40 + int(binary.BigEndian.Uint16(ip[4:6]))
	if end == 40 || end > len(ip) {
		end = len(ip)
	}
	next, off := ip[6], 40
	for next != protoTCP {
		switch next {
		case protoHopBy, protoRoute, protoDest:
			if off+8 > end {
				return Segment{}, FrameMalformed
			}
			l := 8 + int(ip[off+1])*8
			next, off = ip[off], off+l
			if off > end {
				return Segment{}, FrameMalformed
			}
		case protoFrag:
			return Segment{}, FrameFragment
		default:
			return Segment{}, FrameOther
		}
	}
	seg, ok := decodeTCP(ip[off:end])
	if !ok {
		return Segment{}, FrameMalformed
	}
	seg.Src.IP, seg.Dst.IP = fmtIPv6(ip[8:24]), fmtIPv6(ip[24:40])
	return seg, FrameTCP
}

func decodeTCP(t []byte) (Segment, bool) {
	if len(t) < 20 {
		return Segment{}, false
	}
	off := int(t[12]>>4) * 4
	if off < 20 || off > len(t) {
		return Segment{}, false
	}
	return Segment{
		Src:     Endpoint{Port: binary.BigEndian.Uint16(t[0:2])},
		Dst:     Endpoint{Port: binary.BigEndian.Uint16(t[2:4])},
		Seq:     binary.BigEndian.Uint32(t[4:8]),
		Flags:   t[13] & 0x1f,
		Payload: t[off:],
	}, true
}

func fmtIPv4(b []byte) string {
	return strconv.Itoa(int(b[0])) + "." + strconv.Itoa(int(b[1])) + "." + strconv.Itoa(int(b[2])) + "." + strconv.Itoa(int(b[3]))
}

// fmtIPv6 writes 16 bytes the way RFC 5952 does: lower case hex groups with
// leading zeros dropped, and the longest run of two or more zero groups (the
// first of equal runs) as "::". A mapped IPv4 address keeps its dotted tail.
func fmtIPv6(b []byte) string {
	var g [8]uint16
	for i := range g {
		g[i] = binary.BigEndian.Uint16(b[i*2:])
	}
	if g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0xffff {
		return "::ffff:" + fmtIPv4(b[12:16])
	}
	bestAt, bestLen := -1, 0
	for i := 0; i < 8; {
		if g[i] != 0 {
			i++
			continue
		}
		j := i
		for j < 8 && g[j] == 0 {
			j++
		}
		if j-i > bestLen && j-i >= 2 {
			bestAt, bestLen = i, j-i
		}
		i = j
	}
	var sb strings.Builder
	for i := 0; i < 8; i++ {
		if i == bestAt {
			sb.WriteString("::")
			i += bestLen - 1
			continue
		}
		if sb.Len() > 0 && !strings.HasSuffix(sb.String(), ":") {
			sb.WriteByte(':')
		}
		sb.WriteString(strconv.FormatUint(uint64(g[i]), 16))
	}
	return sb.String()
}
