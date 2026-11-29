package resultscan

import (
	"container/list"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/mcpaccess"
)

// Taint store bounds.
const (
	DefaultMaxSessions = 10000
	DefaultTaintTTL    = 24 * time.Hour
)

// TaintStore is the per-session taint state: (org, session) -> a set of
// mcpaccess taint names. Bounded (MaxSessions, LRU eviction; at most
// len(mcpaccess.TaintNames()) names a session) and content-free (Record
// keeps only vocabulary names). Safe for concurrent use.
type TaintStore struct {
	mu    sync.Mutex
	max   int
	ttl   time.Duration
	order *list.List
	byKey map[string]*list.Element
}

type taintEntry struct {
	key     string
	names   map[string]bool
	touched time.Time
}

// NewTaintStore builds a store; a non-positive bound takes the default.
func NewTaintStore(maxSessions int, ttl time.Duration) *TaintStore {
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	if ttl <= 0 {
		ttl = DefaultTaintTTL
	}
	return &TaintStore{max: maxSessions, ttl: ttl, order: list.New(), byKey: map[string]*list.Element{}}
}

func taintKey(org, session string) string { return org + "\x00" + session }

// Record adds names to the session's taints. A name outside the vocabulary
// is dropped (the store never holds anything else). An empty session is
// not recorded: the caller keys a session-less call by its own identity
// (SessionKey).
func (s *TaintStore) Record(org, session string, names []string, now time.Time) {
	if s == nil || session == "" {
		return
	}
	var keep []string
	for _, n := range names {
		if mcpaccess.IsTaintName(n) {
			keep = append(keep, n)
		}
	}
	if len(keep) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := taintKey(org, session)
	el, ok := s.byKey[k]
	if !ok {
		el = s.order.PushFront(&taintEntry{key: k, names: map[string]bool{}})
		s.byKey[k] = el
		for s.order.Len() > s.max {
			old := s.order.Back()
			s.order.Remove(old)
			delete(s.byKey, old.Value.(*taintEntry).key)
		}
	} else {
		s.order.MoveToFront(el)
	}
	e := el.Value.(*taintEntry)
	e.touched = now
	for _, n := range keep {
		e.names[n] = true
	}
}

// Match returns the first of want the session carries ("" = none). An
// entry idle past the TTL is dropped.
func (s *TaintStore) Match(org, session string, want []string, now time.Time) string {
	if s == nil || session == "" || len(want) == 0 {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	el, ok := s.byKey[taintKey(org, session)]
	if !ok {
		return ""
	}
	e := el.Value.(*taintEntry)
	if now.Sub(e.touched) > s.ttl {
		s.order.Remove(el)
		delete(s.byKey, e.key)
		return ""
	}
	for _, w := range want {
		if e.names[w] {
			return w
		}
	}
	return ""
}

// Len reports the number of sessions held.
func (s *TaintStore) Len() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.order.Len()
}

// Names returns a session's taint names (sorted), for tests and the
// decision record; the names are vocabulary only.
func (s *TaintStore) Names(org, session string) []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	el, ok := s.byKey[taintKey(org, session)]
	if !ok {
		return nil
	}
	return sortedKeys(el.Value.(*taintEntry).names)
}

// SessionKey is the key a call's taint is recorded and checked under: the
// sbo_session claim, else the run, else the token id, else the subject -
// so a caller that omits a session id is still tracked by an identity it
// cannot shed mid-token.
func SessionKey(session, run, jti, subject string) string {
	switch {
	case session != "":
		return "session:" + session
	case run != "":
		return "run:" + run
	case jti != "":
		return "jti:" + jti
	case subject != "":
		return "sub:" + subject
	}
	return ""
}
