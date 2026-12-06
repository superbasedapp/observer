package docextract

import "bytes"

// meter.go - the ONE per-document resource meter (v1.49 round 5, LEAD
// design, after three review rounds each found a memory or CPU bomb on a
// path the previous fix had not covered).
//
// Every reader of this package draws from one meter per document: the
// object lexer, every stream filter, the content interpreter and each of
// its nested form frames, the font and CMap parsers, the zip container,
// the XML, HTML, RTF and text readers. It counts two things:
//
//   - work: units of bounded work done (one per workUnit bytes scanned or
//     produced, one per element visited). The deadline is read here and
//     nowhere else, once per checkEvery units, so no reader decides on its
//     own how often to look at the clock (TestDeadlineReadOnlyByTheMeter).
//   - held bytes: what the read keeps live at once (the values it has lexed
//     and keeps, decoded stream output, an entry it inflated, a copy of
//     a string, the operands of every interpreter frame on the stack, the
//     text built). A reader charges a hold before or as it allocates and
//     releases it when the value is dropped; past MaxHeldBytes the read
//     stops (ReasonBytes). A value a cache keeps, or that a nested frame
//     keeps live while an inner one runs, stays charged: nested frames,
//     cached objects and repeated references all draw from the same
//     counter, so no per-frame or per-loop budget can be multiplied by
//     nesting or by references (r4 B2: 17 frames each under its own
//     budget).
//
// Two cumulative budgets ride on the same meter: the decompressed bytes
// (MaxDecompressedBytes, ReasonBytes) and the bytes lexed or copied out of
// a buffer the read already holds (the same bound, so a value materialised
// once per reference is stopped there).
//
// TestEveryLoopIsMetered (meter_test.go) fails when a loop or an
// allocation sized by the input is added in a function that cannot reach
// the meter, unless the function is registered with the reason its loop
// is bounded by a constant.

// workUnit is the bytes one unit of work stands for: a step that scanned or
// produced n bytes charges n/workUnit units (scanned).
const workUnit = 1024

// checkEvery is the units of work between two readings of the clock.
const checkEvery = 64

// meter is one document's resource meter. Not safe for concurrent use: one
// document is read by one goroutine.
type meter struct {
	lim Limits
	// steps counts the units of work charged; nextCheck is the count at
	// which the clock is next read.
	steps, nextCheck int
	// held is the bytes the read keeps live now; peak the most it ever
	// kept (tests, and the child's report).
	held, peak int64
	// inflated counts every byte a decoder produced (MaxDecompressedBytes).
	inflated int64
	// lexed counts the bytes lexed or copied out of a buffer the read
	// already holds (copied).
	lexed int64
	// partial is the first partial reason (a bound or an unread part);
	// stopped: a bound stopped the read; expired: the deadline did.
	partial string
	stopped bool
	expired bool
}

// newMeter is the meter of one read under lim (lim has its defaults).
func newMeter(lim Limits) *meter { return &meter{lim: lim} }

// stop records the bound that stopped the read.
func (m *meter) stop(reason string) {
	if !m.stopped {
		m.stopped = true
		if m.partial == "" {
			m.partial = reason
		}
	}
}

// note records a part that could not be read without stopping the read.
func (m *meter) note(reason string) {
	if m.partial == "" {
		m.partial = reason
	}
}

// tick charges one unit of work: false once the read has stopped (the
// deadline passed, or another bound).
func (m *meter) tick() bool { return m.tickN(1) }

// tickN charges n units of work (n < 1 counts as one) and reads the clock
// once checkEvery units have accrued since the last read, so no step
// between two clock reads costs more than one bounded unit however the
// work is split (S1).
func (m *meter) tickN(n int) bool {
	if m.stopped {
		return false
	}
	m.steps += max(n, 1)
	if m.steps >= m.nextCheck {
		m.nextCheck = m.steps + checkEvery
		if !m.lim.Now().Before(m.lim.Deadline) {
			m.expired = true
			m.stop(ReasonTime)
			return false
		}
	}
	return true
}

// scanned charges the work of walking n bytes (tickN(n/workUnit)).
func (m *meter) scanned(n int) bool { return m.tickN(n / workUnit) }

// hold charges n bytes the read keeps live: false (and stopped,
// ReasonBytes) once the read would keep more than MaxHeldBytes. A hold
// that is refused is not counted (the caller does not keep the value).
func (m *meter) hold(n int64) bool {
	if m.stopped {
		return false
	}
	if n <= 0 {
		return true
	}
	if m.held+n > m.lim.MaxHeldBytes {
		m.stop(ReasonBytes)
		return false
	}
	m.held += n
	m.peak = max(m.peak, m.held)
	return true
}

// release gives back n bytes a hold charged (the value is dropped).
func (m *meter) release(n int64) {
	m.held = max(0, m.held-max(n, 0))
}

// inflate charges n decompressed bytes; false (and stopped, ReasonBytes)
// past MaxDecompressedBytes.
func (m *meter) inflate(n int64) bool {
	m.inflated += n
	if m.inflated > m.lim.MaxDecompressedBytes {
		m.stop(ReasonBytes)
		return false
	}
	return true
}

// copied charges n bytes lexed or copied out of a buffer the read already
// holds (a PDF object lexed by the index, a value of an object stream): false
// (and stopped, ReasonBytes) once the read has lexed more than
// MaxDecompressedBytes in all, or the time bound passed (n is weighed as
// scanned(n)). A parser that lexes each byte of its input once never
// reaches it; one that materialises the same buffer again per reference to
// it (r4 N1, N2) is stopped there, whatever the count of references.
func (m *meter) copied(n int) bool {
	if m.stopped {
		return false
	}
	m.lexed += int64(max(n, 0))
	if m.lexed > m.lim.MaxDecompressedBytes {
		m.stop(ReasonBytes)
		return false
	}
	return m.scanned(n)
}

// room is the decompressed bytes left.
func (m *meter) room() int64 { return max(0, m.lim.MaxDecompressedBytes-m.inflated) }

// pullChunk is the most bytes a third-party tokenizer pulls through a
// meteredReader in one Read, so the clock is read between two pulls of at
// most this size however large the token it is building.
const pullChunk = 64 * workUnit

// meteredReader is the input a third-party tokenizer (encoding/xml,
// x/net/html) reads: every byte it pulls is charged to the meter as it is
// pulled, weighed as scanned and held, so a token of megabytes is stopped
// by the clock or the held bound while the tokenizer builds it, not
// weighed after it was built whole (v1.49 gate: one 60 MB character-data
// token ran 8.5 s past the deadline under the race detector and 0.5 s
// without it, the meter blind to it).
//
// heldPer is the bytes held per byte pulled: what the tokenizer keeps of a
// token while it builds it. take hands the hold charged since the last take
// to the caller, which releases it once the token is dropped.
type meteredReader struct {
	r       *bytes.Reader
	m       *meter
	heldPer int64
	// carry is the bytes pulled not yet charged as a whole unit of work.
	carry int
	// held is the hold charged since the last take.
	held int64
}

// newMeteredReader reads data under m, holding heldPer bytes per byte
// pulled.
func newMeteredReader(data []byte, m *meter, heldPer int64) *meteredReader {
	return &meteredReader{r: bytes.NewReader(data), m: m, heldPer: heldPer}
}

// Read pulls at most pullChunk bytes and charges them; errStop once a
// bound stopped the read (the tokenizer then fails, and the caller reports
// the bound).
func (mr *meteredReader) Read(p []byte) (int, error) {
	if mr.m.stopped {
		return 0, errStop
	}
	if len(p) > pullChunk {
		p = p[:pullChunk]
	}
	n, err := mr.r.Read(p)
	if n == 0 {
		return 0, err
	}
	mr.carry += n
	units := mr.carry / workUnit
	mr.carry %= workUnit
	if units > 0 && !mr.m.tickN(units) {
		return 0, errStop
	}
	if !mr.m.hold(mr.heldPer * int64(n)) {
		return 0, errStop
	}
	mr.held += mr.heldPer * int64(n)
	return n, err
}

// take returns the hold charged since the last take; the caller now owns
// it and releases it.
func (mr *meteredReader) take() int64 {
	h := mr.held
	mr.held = 0
	return h
}
