package redactbody

import (
	"container/list"
	"errors"
	"sync"
	"time"
)

// Stash defaults.
const (
	// DefaultStashEntries bounds the plans held at once. A gate whose stash
	// is full refuses the request rather than evict a plan a request still
	// needs (an evicted plan would forward its body unredacted).
	DefaultStashEntries = 4096
	// DefaultStashPerOrg is one org's share of a stash shared by many orgs
	// (NewStashBounded; finding W23R-3, the verdict cache's L-180 rule): an
	// org whose live plans reach its share is refused its next one, and no
	// other org is.
	DefaultStashPerOrg = 1024
	// DefaultStashAge is how long a plan is held for its request's
	// transform. Admission and the transform run back to back on one
	// request, so a live plan is taken within milliseconds; an older one
	// belongs to a request that was refused before its transform.
	DefaultStashAge = 2 * time.Minute
	// tombstoneFactor sizes the expired-plan markers (entries x factor, held
	// for age x factor): a request whose plan expired is still refused, not
	// forwarded unredacted.
	tombstoneFactor = 4
)

// ErrPlanExpired is Take's answer for a request whose plan was decided but
// expired before its transform: the transform refuses the request.
var ErrPlanExpired = errors.New("redactbody: the request's redaction expired before it was applied")

// Stash holds each request's redaction plan between the admission gate and
// the request transform: in memory, keyed by (org, request instance id),
// bounded in entries (in all, and per org) and age, each plan taken once. A plan that expires
// leaves a small content-free marker so its request is refused, not
// forwarded unredacted. Safe for concurrent use; build it with NewStash.
// Nothing here logs or persists a plan.
//
// The key is the gateway-minted id of one HTTP request
// (aigateway.NewRequestInstanceID, carried as AdmissionRequest.InstanceID and
// TransformInput.InstanceID), never the client's request id (merge row
// W2M-64, lead ruling L-237): two in-flight requests may share a client id,
// and keyed by it one request's transform could take the other's plan, or
// none, and forward a body admission decided to redact unredacted; a
// corrected retry reusing the id would meet the first's expired marker. Put
// refuses a key that is already held rather than overwrite it.
type Stash struct {
	max    int
	perOrg int
	maxAge time.Duration
	now    func() time.Time

	mu      sync.Mutex
	order   *list.List // live plans, front = newest
	entries map[stashKey]*list.Element
	// live counts each org's live plans, kept in step with entries (Put,
	// Take, expire), so the per-org share is checked without a walk.
	live    map[string]int
	tombs   *list.List // expired markers, front = newest
	expired map[stashKey]*list.Element
}

type stashKey struct{ org, instanceID string }

type stashEntry struct {
	key  stashKey
	plan Plan
	at   time.Time
}

type tombEntry struct {
	key stashKey
	at  time.Time
}

// NewStash builds a stash of at most max plans (<= 0 is
// DefaultStashEntries), each held at most maxAge (<= 0 is DefaultStashAge),
// for a single org's gateway: one org may hold the whole bound. A stash
// shared by many orgs is built with NewStashBounded. now defaults to
// time.Now.
func NewStash(max int, maxAge time.Duration, now func() time.Time) *Stash {
	if max <= 0 {
		max = DefaultStashEntries
	}
	return NewStashBounded(max, max, maxAge, now)
}

// NewStashBounded is NewStash with a per-org share: one org holds at most
// perOrg live plans (<= 0 is DefaultStashPerOrg, capped at max), so an org
// that fills its share is refused its next plan while every other org's
// request is still held. A plan is never evicted to make room.
func NewStashBounded(max, perOrg int, maxAge time.Duration, now func() time.Time) *Stash {
	if max <= 0 {
		max = DefaultStashEntries
	}
	if perOrg <= 0 {
		perOrg = DefaultStashPerOrg
	}
	if perOrg > max {
		perOrg = max
	}
	if maxAge <= 0 {
		maxAge = DefaultStashAge
	}
	if now == nil {
		now = time.Now
	}
	return &Stash{
		max: max, perOrg: perOrg, maxAge: maxAge, now: now,
		order: list.New(), entries: map[stashKey]*list.Element{}, live: map[string]int{},
		tombs: list.New(), expired: map[stashKey]*list.Element{},
	}
}

// Put holds plan for the request instanceID names. It reports false when the
// request cannot be held (no org or instance id, a plan already held under
// the key, the stash full of live plans, or the org's share full): the gate
// then refuses the request. An occupied key is refused, never overwritten: the plan already
// there belongs to the request that put it.
func (s *Stash) Put(org, instanceID string, plan Plan) bool {
	if s == nil || org == "" || instanceID == "" {
		return false
	}
	k := stashKey{org, instanceID}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.expire(now)
	if _, ok := s.entries[k]; ok {
		return false
	}
	if s.order.Len() >= s.max || s.live[org] >= s.perOrg {
		return false
	}
	if el, ok := s.expired[k]; ok {
		s.tombs.Remove(el)
		delete(s.expired, k)
	}
	s.entries[k] = s.order.PushFront(&stashEntry{key: k, plan: plan, at: now})
	s.live[org]++
	return true
}

// Take removes and returns the plan held for the request instanceID names.
// found is false when none is held (the caller forwards the body as it is
// only when admission held no redaction for the request:
// TransformInput.RedactionHeld); ErrPlanExpired when one was held and
// expired (the request is refused).
func (s *Stash) Take(org, instanceID string) (plan Plan, found bool, err error) {
	if s == nil {
		return Plan{}, false, nil
	}
	k := stashKey{org, instanceID}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire(s.now())
	if el, ok := s.entries[k]; ok {
		s.order.Remove(el)
		delete(s.entries, k)
		s.dropLive(org)
		return el.Value.(*stashEntry).plan, true, nil
	}
	if el, ok := s.expired[k]; ok {
		s.tombs.Remove(el)
		delete(s.expired, k)
		return Plan{}, false, ErrPlanExpired
	}
	return Plan{}, false, nil
}

// Holds reports whether a live plan is held for the request instanceID
// names. The gate reads it after holding a plan, so its verdict can say the
// request must be rewritten (aigateway.AdmissionVerdict.RedactionHeld). A
// plan past maxAge is expired first, so it is never reported held
// (W23R-14).
func (s *Stash) Holds(org, instanceID string) bool {
	if s == nil || org == "" || instanceID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire(s.now())
	_, ok := s.entries[stashKey{org, instanceID}]
	return ok
}

// Len is the number of live plans held.
func (s *Stash) Len() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.order.Len()
}

// expire turns plans older than maxAge into content-free markers and drops
// markers past their own bound. Callers hold mu.
func (s *Stash) expire(now time.Time) {
	for el := s.order.Back(); el != nil; el = s.order.Back() {
		e := el.Value.(*stashEntry)
		if now.Sub(e.at) < s.maxAge {
			break
		}
		s.order.Remove(el)
		delete(s.entries, e.key)
		s.dropLive(e.key.org)
		s.expired[e.key] = s.tombs.PushFront(&tombEntry{key: e.key, at: e.at})
	}
	for el := s.tombs.Back(); el != nil; el = s.tombs.Back() {
		t := el.Value.(*tombEntry)
		if s.tombs.Len() <= s.max*tombstoneFactor && now.Sub(t.at) < s.maxAge*tombstoneFactor {
			break
		}
		s.tombs.Remove(el)
		delete(s.expired, t.key)
	}
}

// dropLive gives one live plan of org back to its share. Callers hold mu.
func (s *Stash) dropLive(org string) {
	if n := s.live[org] - 1; n > 0 {
		s.live[org] = n
		return
	}
	delete(s.live, org)
}
