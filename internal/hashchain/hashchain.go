package hashchain

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// HashSize is the byte length of every chain hash (SHA-256).
const HashSize = sha256.Size

// ErrTamper is the error every verification fault wraps.
var ErrTamper = errors.New("hashchain: chain tampered")

// Encoder accumulates "name=len:value\n" fields in the order the caller
// writes them, after a domain line. The length prefix makes the encoding
// unambiguous for any value bytes. Callers write every field of their row in
// a FIXED order, from the row as stored, so re-reading the row reproduces
// the bytes exactly.
type Encoder struct{ sb strings.Builder }

// NewEncoder starts an encoding under domain (one domain per record shape
// and version, e.g. "sbo-gw-audit-row-v1").
func NewEncoder(domain string) *Encoder {
	e := &Encoder{}
	e.sb.WriteString(domain)
	e.sb.WriteByte('\n')
	return e
}

// Str writes a string field.
func (e *Encoder) Str(name, v string) *Encoder {
	e.sb.WriteString(name)
	e.sb.WriteByte('=')
	e.sb.WriteString(strconv.Itoa(len(v)))
	e.sb.WriteByte(':')
	e.sb.WriteString(v)
	e.sb.WriteByte('\n')
	return e
}

// Int writes an integer field in base 10.
func (e *Encoder) Int(name string, v int64) *Encoder { return e.Str(name, strconv.FormatInt(v, 10)) }

// Float writes a float field in its shortest exact form ('g', -1), which a
// float64 read back from a REAL or DOUBLE PRECISION column reproduces.
func (e *Encoder) Float(name string, v float64) *Encoder {
	return e.Str(name, strconv.FormatFloat(v, 'g', -1, 64))
}

// Unix writes a time as its unix seconds, or "" for the zero time.
func (e *Encoder) Unix(name string, t time.Time) *Encoder {
	if t.IsZero() {
		return e.Str(name, "")
	}
	return e.Int(name, t.Unix())
}

// Bytes returns the encoding.
func (e *Encoder) Bytes() []byte { return []byte(e.sb.String()) }

// Genesis returns the head hash of org's empty chain under domain:
// SHA-256(domain || org). Seq 0 has this hash; the first row is seq 1.
func Genesis(domain, org string) []byte {
	sum := sha256.Sum256([]byte(domain + org))
	return sum[:]
}

// Link returns row_hash = SHA-256(prev_hash || canonical), the order the AI
// gateway's audit chain uses.
func Link(prevHash, canonical []byte) []byte {
	h := sha256.New()
	h.Write(prevHash)
	h.Write(canonical)
	return h.Sum(nil)
}

// LinkCanonicalFirst returns SHA-256(canonical || prev_hash), the order
// internal/mcpgw/audit's chain was built with; it exists so that chain can
// move onto this package without re-hashing stored rows.
func LinkCanonicalFirst(prevHash, canonical []byte) []byte {
	h := sha256.New()
	h.Write(canonical)
	h.Write(prevHash)
	return h.Sum(nil)
}

// LinkFunc is a link order: Link or LinkCanonicalFirst.
type LinkFunc func(prevHash, canonical []byte) []byte

// Entry is one stored chain row as a verifier sees it: its position, the two
// stored hashes and the canonical encoding recomputed from its stored
// columns. A nil Canonical means the row could not be encoded.
type Entry struct {
	Seq       int64
	PrevHash  []byte
	RowHash   []byte
	Canonical []byte
}

// Position is a trusted chain position: seq 0 and the genesis hash for a full
// walk, or an anchor's seq and row hash.
type Position struct {
	Seq  int64
	Hash []byte
}

// Fault is the first break a verifier found.
type Fault struct {
	Seq    int64
	Reason string
}

func (f Fault) Error() string { return fmt.Sprintf("%v at seq %d: %s", ErrTamper, f.Seq, f.Reason) }

// Unwrap makes errors.Is(f, ErrTamper) true.
func (f Fault) Unwrap() error { return ErrTamper }

// Result summarises a walk.
type Result struct {
	// Records is the number of entries verified before the walk stopped.
	Records int
	// Head is the last good position.
	Head Position
	// Fault is nil when every entry verified.
	Fault *Fault
}

// OK reports whether the walk found no fault.
func (r Result) OK() bool { return r.Fault == nil }

// Verify walks entries (which must be ordered by seq and start at
// from.Seq+1) from the trusted position from, and returns the first break:
// a seq that is not exactly the previous plus one (a deleted, inserted or
// reordered row), a prev_hash that does not equal the previous row_hash, a
// row that could not be encoded, or a row_hash that does not recompute from
// the row's canonical encoding (an edited row). An empty input verifies
// trivially at from.
func Verify(from Position, entries []Entry, link LinkFunc) Result {
	if link == nil {
		link = Link
	}
	res := Result{Head: from}
	for i, e := range entries {
		want := res.Head.Seq + 1
		switch {
		case e.Seq != want:
			res.Fault = &Fault{Seq: e.Seq, Reason: fmt.Sprintf("expected seq %d (a row was deleted, inserted or reordered)", want)}
		case e.Canonical == nil:
			res.Fault = &Fault{Seq: e.Seq, Reason: "the row could not be encoded"}
		case !bytes.Equal(e.PrevHash, res.Head.Hash):
			res.Fault = &Fault{Seq: e.Seq, Reason: "prev_hash does not link to the previous row"}
		case !bytes.Equal(e.RowHash, link(e.PrevHash, e.Canonical)):
			res.Fault = &Fault{Seq: e.Seq, Reason: "row_hash does not recompute (the row was altered)"}
		}
		if res.Fault != nil {
			return res
		}
		res.Records = i + 1
		res.Head = Position{Seq: e.Seq, Hash: e.RowHash}
	}
	return res
}
