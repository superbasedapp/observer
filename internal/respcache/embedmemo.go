package respcache

import (
	"crypto/sha256"
	"sync"
	"time"
)

// embedmemo.go remembers the embeddings the semantic tier paid for, so the
// store of a request (S-9 After, off the client path) reuses the embedding
// its own lookup made instead of a second embeddings call (W2M-60 D5). The
// memo is keyed by content (org, embeddings model, the SHA-256 of the text),
// never by a request id: one text has one embedding whichever request asked
// (cross-lane rule L-237). Bounded in size and age.

const (
	// embedMemoCapacity bounds the remembered embeddings; past it the
	// oldest goes.
	embedMemoCapacity = 256
	// embedMemoTTL is how long an embedding is reused: longer than a
	// request's lookup-to-store span, short enough to hold little.
	embedMemoTTL = 15 * time.Minute
)

// memoKey is one remembered embedding's identity: the org whose upstream
// made it, the embeddings model and the text's digest.
type memoKey struct {
	org, model string
	sum        [sha256.Size]byte
}

func newMemoKey(org, model, text string) memoKey {
	return memoKey{org: org, model: model, sum: sha256.Sum256([]byte(text))}
}

type memoEntry struct {
	vec []float32
	at  time.Time
	seq uint64
}

// embedMemo is the bounded memo. Safe for concurrent use.
type embedMemo struct {
	mu  sync.Mutex
	seq uint64
	m   map[memoKey]memoEntry
}

func newEmbedMemo() *embedMemo { return &embedMemo{m: map[memoKey]memoEntry{}} }

// fresh reports whether an entry made at at may still be reused at now.
func fresh(at, now time.Time) bool { return !now.Before(at) && now.Sub(at) < embedMemoTTL }

// get returns k's embedding if one was remembered recently.
func (m *embedMemo) get(k memoKey, now time.Time) ([]float32, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.m[k]
	if !ok || !fresh(e.at, now) {
		return nil, false
	}
	return e.vec, true
}

// put remembers k's embedding, dropping stale entries and, when full, the
// oldest one.
func (m *embedMemo) put(k memoKey, vec []float32, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.m[k]; !ok && len(m.m) >= embedMemoCapacity {
		var (
			oldest    memoKey
			oldestSeq uint64
			found     bool
		)
		for key, e := range m.m {
			if !fresh(e.at, now) {
				delete(m.m, key)
				continue
			}
			if !found || e.seq < oldestSeq {
				oldest, oldestSeq, found = key, e.seq, true
			}
		}
		if found && len(m.m) >= embedMemoCapacity {
			delete(m.m, oldest)
		}
	}
	m.seq++
	m.m[k] = memoEntry{vec: vec, at: now, seq: m.seq}
}

// forgetOrg drops every embedding remembered for org.
func (m *embedMemo) forgetOrg(org string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.m {
		if k.org == org {
			delete(m.m, k)
		}
	}
}
