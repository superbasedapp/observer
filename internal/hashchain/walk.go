package hashchain

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
)

// The anchored walk (lane W2-AUDIT2): the verification every chain's
// verifier runs, over pages of entries a caller loads, against the chain's
// signed anchors. The caller owns its storage; Walk owns the rule.

// AnchorCheck is one anchor's verdict in a walk.
type AnchorCheck struct {
	Seq int64
	// SignatureOK: the signature verifies under the keys in use.
	SignatureOK bool
	// Reached: the walk reached this seq; RowMatches: the row's hash there
	// is the anchor's.
	Reached, RowMatches bool
	// Missing: the walk ended cleanly below this signed anchor, so the rows
	// up to it are gone (a cut tail verifies up to where it was cut).
	Missing bool
}

// WalkInput configures Walk.
type WalkInput struct {
	// Domain is the anchor signature domain.
	Domain string
	// Start is the trusted position the walk begins at (genesis, an
	// anchor's position, or an unanchored link: see Unanchored).
	Start Position
	// StartAnchor is the anchor Start came from (nil: genesis or an
	// unanchored link); it vouches for its own position.
	StartAnchor *Anchor
	// Unanchored marks a Start taken from a stored link rather than genesis
	// or an anchor: the walk is then authenticated BACKWARDS only, by the
	// first signed anchor it reaches, and OK requires one.
	Unanchored bool
	// Anchors are the chain's anchors, oldest first; those below Start are
	// ignored.
	Anchors []Anchor
	// Keys is the trusted key set; empty checks each anchor against its own
	// recorded key (internal consistency only).
	Keys []ed25519.PublicKey
	// Load returns up to limit entries after seq, in seq order; an empty
	// page ends the walk.
	Load func(after int64, limit int) ([]Entry, error)
	// PageSize is how many entries one Load takes (<= 0: 1000).
	PageSize int
	// Link is the link order (nil: Link).
	Link LinkFunc
}

// WalkReport is what Walk found.
type WalkReport struct {
	Start       Position
	StartAnchor *Anchor
	Unanchored  bool
	// RecordedKey: anchors were checked against their recorded keys.
	RecordedKey bool
	Result      Result
	Anchors     []AnchorCheck
}

// OK reports that the walk found no break, every anchor it reached verified
// and matched, no signed anchor lies past the head of a clean walk, and an
// unanchored start was authenticated by a reached anchor.
func (r WalkReport) OK() bool {
	if !r.Result.OK() {
		return false
	}
	backed := false
	for _, a := range r.Anchors {
		if !a.SignatureOK || (a.Reached && !a.RowMatches) || a.Missing {
			return false
		}
		if a.Reached && a.RowMatches {
			backed = true
		}
	}
	return !r.Unanchored || backed
}

// FirstBreak describes the first problem of a report that is not OK, as a
// seq and a reason ("" when OK).
func (r WalkReport) FirstBreak() (int64, string) {
	if f := r.Result.Fault; f != nil {
		return f.Seq, f.Reason
	}
	for _, a := range r.Anchors {
		switch {
		case !a.SignatureOK:
			return a.Seq, "the anchor's signature does not verify"
		case a.Reached && !a.RowMatches:
			return a.Seq, "the anchor does not match the row at its seq"
		case a.Missing:
			return r.Result.Head.Seq + 1, fmt.Sprintf("the chain ends at seq %d, but a signed anchor exists at seq %d: rows %d to %d are missing",
				r.Result.Head.Seq, a.Seq, r.Result.Head.Seq+1, a.Seq)
		}
	}
	if !r.OK() {
		return r.Start.Seq + 1, "the rows before this one are gone and no signed anchor after it vouches for the rest"
	}
	return 0, ""
}

// Walk verifies a chain from in.Start against its anchors.
func Walk(in WalkInput) (WalkReport, error) {
	rep := WalkReport{Start: in.Start, StartAnchor: in.StartAnchor, Unanchored: in.Unanchored, RecordedKey: len(in.Keys) == 0}
	page := in.PageSize
	if page <= 0 {
		page = 1000
	}
	link := in.Link
	if link == nil {
		link = Link
	}
	bySeq := map[int64]int{}
	anchorAt := map[int64]Anchor{}
	for _, a := range in.Anchors {
		if a.Seq < in.Start.Seq {
			continue
		}
		keys := in.Keys
		if len(keys) == 0 {
			keys = []ed25519.PublicKey{a.PublicKey}
		}
		bySeq[a.Seq] = len(rep.Anchors)
		anchorAt[a.Seq] = a
		rep.Anchors = append(rep.Anchors, AnchorCheck{Seq: a.Seq, SignatureOK: VerifyAnchorAny(in.Domain, a, keys)})
	}
	if in.StartAnchor != nil {
		if i, ok := bySeq[in.StartAnchor.Seq]; ok {
			rep.Anchors[i].Reached, rep.Anchors[i].RowMatches = true, true
		}
	}
	rep.Result = Result{Head: in.Start}
	for {
		entries, err := in.Load(rep.Result.Head.Seq, page)
		if err != nil {
			return rep, err
		}
		if len(entries) == 0 {
			break
		}
		res := Verify(rep.Result.Head, entries, link)
		for _, e := range entries[:res.Records] {
			if i, ok := bySeq[e.Seq]; ok {
				rep.Anchors[i].Reached = true
				rep.Anchors[i].RowMatches = bytes.Equal(anchorAt[e.Seq].RowHash, e.RowHash)
			}
		}
		rep.Result.Records += res.Records
		rep.Result.Head = res.Head
		if res.Fault != nil {
			rep.Result.Fault = res.Fault
			break
		}
		if len(entries) < page {
			break
		}
	}
	if rep.Result.Fault == nil {
		for i := range rep.Anchors {
			if !rep.Anchors[i].Reached {
				rep.Anchors[i].Missing = true
			}
		}
	}
	return rep, nil
}
