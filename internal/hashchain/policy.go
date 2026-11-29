package hashchain

import "time"

// AnchorPolicy says when a chain's head is due a new signed anchor (lane
// W2-AUDIT2 moved the rule here so every chain shares one owner: the AI
// gateway's gw_audit chain and the org's admin audit_log chain).
type AnchorPolicy struct {
	// Every: sign once the head is this many rows past the last anchor
	// (<= 0: DefaultAnchorEvery).
	Every int64
	// Interval: sign once this long has passed since the last anchor and
	// the head has moved at all (<= 0: DefaultAnchorInterval).
	Interval time.Duration
}

// The default anchor policy: every 1000 rows, or hourly while the chain
// grows.
const (
	DefaultAnchorEvery    int64 = 1000
	DefaultAnchorInterval       = time.Hour
)

// anchorRule is one row of anchorRules: when its predicate holds, due is the
// answer.
type anchorRule struct {
	name string
	when func(head Position, last *Anchor, now time.Time, p AnchorPolicy) bool
	due  bool
}

// anchorRules is the ordered table AnchorDue walks; the first row that
// matches decides.
var anchorRules = []anchorRule{
	{name: "empty chain", due: false, when: func(h Position, _ *Anchor, _ time.Time, _ AnchorPolicy) bool {
		return h.Seq == 0
	}},
	{name: "first anchor", due: true, when: func(_ Position, last *Anchor, _ time.Time, _ AnchorPolicy) bool {
		return last == nil
	}},
	{name: "head not past the last anchor", due: false, when: func(h Position, last *Anchor, _ time.Time, _ AnchorPolicy) bool {
		return h.Seq <= last.Seq
	}},
	{name: "enough rows", due: true, when: func(h Position, last *Anchor, _ time.Time, p AnchorPolicy) bool {
		return h.Seq-last.Seq >= p.Every
	}},
	{name: "long enough", due: true, when: func(_ Position, last *Anchor, now time.Time, p AnchorPolicy) bool {
		return now.Sub(last.SignedAt) >= p.Interval
	}},
}

// AnchorDue reports whether a new anchor of head is due, given the chain's
// last anchor (nil: none yet) and the policy.
func AnchorDue(head Position, last *Anchor, now time.Time, p AnchorPolicy) bool {
	if p.Every <= 0 {
		p.Every = DefaultAnchorEvery
	}
	if p.Interval <= 0 {
		p.Interval = DefaultAnchorInterval
	}
	for _, r := range anchorRules {
		if r.when(head, last, now, p) {
			return r.due
		}
	}
	return false
}
