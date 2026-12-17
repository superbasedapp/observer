package secrecord

import "sort"

// Limits of one direction's reorder buffer. Loopback frames reach the recorder
// in the order they were sent, so the buffer is a guard, not a working part.
const (
	maxOOOSegments = 16
	maxOOOBytes    = 256 << 10
)

// dirStream puts the segments of one direction of a TCP connection back into
// a byte stream. It keeps no copy of bytes already handed on.
type dirStream struct {
	started bool
	next    uint32
	ooo     []oooSeg
	oooSize int
}

type oooSeg struct {
	seq  uint32
	data []byte
}

// seqLess reports a < b in TCP sequence arithmetic.
func seqLess(a, b uint32) bool { return int32(a-b) < 0 }

// syn opens the direction: the first data byte is at seq+1.
func (d *dirStream) syn(seq uint32) {
	d.started, d.next = true, seq+1
	d.ooo, d.oooSize = nil, 0
}

// push adds a segment's payload. It returns the bytes that are now in order
// (nil when none) and the number of bytes that were skipped because they never
// arrived (0 when the stream is whole). midstream says the stream was joined
// at this segment rather than opened by a SYN.
func (d *dirStream) push(seq uint32, payload []byte) (out []byte, lost int, midstream bool) {
	if len(payload) == 0 {
		return nil, 0, false
	}
	if !d.started {
		d.started, d.next, midstream = true, seq, true
	}
	switch {
	case seq == d.next:
		out = payload
		d.next += uint32(len(payload))
	case seqLess(seq, d.next):
		// Already seen, or overlapping what was seen: keep only the new tail.
		skip := d.next - seq
		if int(skip) >= len(payload) {
			return nil, 0, midstream
		}
		out = payload[skip:]
		d.next += uint32(len(out))
	default:
		d.stash(seq, payload)
		if len(d.ooo) <= maxOOOSegments && d.oooSize <= maxOOOBytes {
			return nil, 0, midstream
		}
		// The missing bytes did not come: skip to the lowest stashed segment.
		lost = int(d.ooo[0].seq - d.next)
		d.next = d.ooo[0].seq
	}
	return d.drain(out), lost, midstream
}

// stash keeps an ahead-of-order segment, ordered by sequence number.
func (d *dirStream) stash(seq uint32, payload []byte) {
	i := sort.Search(len(d.ooo), func(i int) bool { return !seqLess(d.ooo[i].seq, seq) })
	if i < len(d.ooo) && d.ooo[i].seq == seq && len(d.ooo[i].data) >= len(payload) {
		return
	}
	cp := append([]byte(nil), payload...)
	if i < len(d.ooo) && d.ooo[i].seq == seq {
		d.oooSize += len(cp) - len(d.ooo[i].data)
		d.ooo[i].data = cp
		return
	}
	d.ooo = append(d.ooo, oooSeg{})
	copy(d.ooo[i+1:], d.ooo[i:])
	d.ooo[i] = oooSeg{seq: seq, data: cp}
	d.oooSize += len(cp)
}

// drain appends every stashed segment that is now next in line.
func (d *dirStream) drain(out []byte) []byte {
	for len(d.ooo) > 0 {
		s := d.ooo[0]
		if seqLess(d.next, s.seq) {
			break
		}
		d.ooo, d.oooSize = d.ooo[1:], d.oooSize-len(s.data)
		skip := d.next - s.seq
		if int(skip) >= len(s.data) {
			continue
		}
		out = append(append([]byte(nil), out...), s.data[skip:]...)
		d.next += uint32(len(s.data)) - skip
	}
	return out
}

// pending reports bytes that sit in the buffer waiting for a hole to fill. At
// the end of a flow they are a gap, never read.
func (d *dirStream) pending() int { return d.oooSize }
