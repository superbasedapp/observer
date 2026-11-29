package respcache

import (
	"math"
	"sync"
	"time"
)

// Cosine is the cosine similarity of a and b; 0 when either is empty, of
// different lengths or of zero norm.
func Cosine(a, b []float32) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		x, y := float64(a[i]), float64(b[i])
		dot += x * y
		na += x * x
		nb += y * y
	}
	if na == 0 || nb == 0 {
		return 0
	}
	s := dot / (math.Sqrt(na) * math.Sqrt(nb))
	if math.IsNaN(s) {
		return 0
	}
	return s
}

// Candidate is one stored answer the semantic tier may match.
type Candidate struct {
	KeyHash    string
	Model      string
	PolicyHash string
	Vector     []float32
}

// Match is the semantic tier's choice.
type Match struct {
	KeyHash    string
	Similarity float64
}

// BestMatch returns the candidate most similar to query, if any reaches
// floor. A candidate for another model or another policy hash is never a
// match, whatever its similarity (review F-15): the caller's partition
// already excludes them, and this is the second check. A floor below
// MinSimilarityFloor is raised to it.
func BestMatch(query []float32, model, policyHash string, cands []Candidate, floor float64) (Match, bool) {
	if floor < MinSimilarityFloor || math.IsNaN(floor) {
		floor = MinSimilarityFloor
	}
	best, found := Match{}, false
	for _, c := range cands {
		if c.Model != model || c.PolicyHash != policyHash {
			continue
		}
		s := Cosine(query, c.Vector)
		if s >= floor && (!found || s > best.Similarity) {
			best, found = Match{KeyHash: c.KeyHash, Similarity: s}, true
		}
	}
	return best, found
}

// DefaultIndexCapacity is the most vectors an Index holds across every org.
const DefaultIndexCapacity = 10000

// MaxPartitionEntries bounds one partition's candidates, so a match scans a
// bounded list.
const MaxPartitionEntries = 256

// Index is the semantic tier's bounded in-process vector index (the
// "bounded in-process form" of operator decision D-27: no vector store, no
// embedding column). Vectors live only in this process: a replica serves a
// semantic hit only for what it stored itself, and a restart forgets
// everything (exact hits are unaffected). When full, the oldest vector goes.
// Safe for concurrent use.
type Index struct {
	mu       sync.Mutex
	capacity int
	seq      uint64
	parts    map[string][]indexEntry
	count    int
}

type indexEntry struct {
	org, service, keyID string
	cand                Candidate
	expires             time.Time
	seq                 uint64
}

// NewIndex builds an index holding at most capacity vectors (<= 0 means
// DefaultIndexCapacity).
func NewIndex(capacity int) *Index {
	if capacity <= 0 {
		capacity = DefaultIndexCapacity
	}
	return &Index{capacity: capacity, parts: map[string][]indexEntry{}}
}

// IndexEntry is what Add records: the org, service and key it belongs to
// (for purge), the partition (an HMAC under the policy salt) and the
// candidate.
type IndexEntry struct {
	Org, Service, KeyID, Partition string
	Candidate                      Candidate
	Expires                        time.Time
}

// Add records one vector, replacing an entry with the same key hash.
func (x *Index) Add(e IndexEntry) {
	if x == nil || len(e.Candidate.Vector) == 0 {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.seq++
	list := x.parts[e.Partition]
	for i := range list {
		if list[i].cand.KeyHash == e.Candidate.KeyHash {
			list = append(list[:i], list[i+1:]...)
			x.count--
			break
		}
	}
	if len(list) >= MaxPartitionEntries {
		list = list[1:]
		x.count--
	}
	list = append(list, indexEntry{org: e.Org, service: e.Service, keyID: e.KeyID, cand: e.Candidate, expires: e.Expires, seq: x.seq})
	x.parts[e.Partition] = list
	x.count++
	for x.count > x.capacity {
		x.evictOldest()
	}
}

// evictOldest drops the oldest vector. Called with mu held.
func (x *Index) evictOldest() {
	var (
		oldestPart string
		oldestSeq  uint64
		found      bool
	)
	for p, list := range x.parts {
		if len(list) > 0 && (!found || list[0].seq < oldestSeq) {
			oldestPart, oldestSeq, found = p, list[0].seq, true
		}
	}
	if !found {
		x.count = 0
		return
	}
	x.parts[oldestPart] = x.parts[oldestPart][1:]
	if len(x.parts[oldestPart]) == 0 {
		delete(x.parts, oldestPart)
	}
	x.count--
}

// Search returns the best unexpired match in partition at now.
func (x *Index) Search(partition, model, policyHash string, query []float32, floor float64, now time.Time) (Match, bool) {
	if x == nil {
		return Match{}, false
	}
	x.mu.Lock()
	list := x.parts[partition]
	cands := make([]Candidate, 0, len(list))
	for _, e := range list {
		if now.Before(e.expires) {
			cands = append(cands, e.cand)
		}
	}
	x.mu.Unlock()
	return BestMatch(query, model, policyHash, cands, floor)
}

// Has reports whether partition holds an unexpired candidate for model and
// policyHash at now: the semantic lookup asks it before it pays for an
// embeddings call (a partition with nothing to match can only miss).
func (x *Index) Has(partition, model, policyHash string, now time.Time) bool {
	if x == nil {
		return false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, e := range x.parts[partition] {
		if now.Before(e.expires) && e.cand.Model == model && e.cand.PolicyHash == policyHash {
			return true
		}
	}
	return false
}

// Purge drops every vector of org that matches the scope ("" service and
// key id: all of org's).
func (x *Index) Purge(org, service, keyID string) int {
	if x == nil {
		return 0
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	n := 0
	for p, list := range x.parts {
		kept := list[:0]
		for _, e := range list {
			if e.org == org && (service == "" || e.service == service) && (keyID == "" || e.keyID == keyID) {
				n++
				continue
			}
			kept = append(kept, e)
		}
		if len(kept) == 0 {
			delete(x.parts, p)
		} else {
			x.parts[p] = kept
		}
	}
	x.count -= n
	return n
}

// Len is the number of vectors held.
func (x *Index) Len() int {
	if x == nil {
		return 0
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.count
}
