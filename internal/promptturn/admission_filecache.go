package promptturn

import (
	"container/list"
	"crypto/sha256"
	"sync"
	"sync/atomic"
	"time"

	"github.com/marmutapp/superbased-observer/internal/docextract"
)

// admission_filecache.go - two process-wide guards on reading files (v1.49
// round 3, lane files S6 and S7; round 4, lane pdf S-d and S-e):
//
//   - a limiter (FileReadLimiter): at most MaxConcurrentFileReads files are
//     decoded and parsed at once in one process, whatever the number of
//     requests, so a burst of requests each carrying 32 files cannot hold
//     32 x (32 MiB in, 64 MiB inflated) at once on a pooled gateway; and at
//     most MaxFileReadsPerTenant of them for one tenant (the view's
//     CachePartition, the org id on a shared gateway), so one org's
//     uploads can never hold every slot and starve the other orgs' file
//     reading. A file that cannot get a slot within its request's file time
//     is unaccounted ("unread:time"), never read past the budget;
//   - a cache (FileCache): an extraction remembered by the digest of the
//     file's payload, consulted before a slot is taken, so a chat that
//     re-sends the same attachment every turn is parsed once and a cache
//     hit never waits behind a slow read. Only a deterministic result is
//     kept: a read the wall-time bound cut short (Result.Expired) is never
//     cached. One tenant holds at most a quarter of the entries and bytes.

// MaxConcurrentFileReads bounds the file reads running at once in one
// process (S7; raised from 4 to 8 in round 5, when the reads moved into
// resource-limited child processes, docextractproc).
const MaxConcurrentFileReads = 8

// MaxFileReadsPerTenant bounds the file reads one tenant runs at once in a
// process shared by tenants (r4 S-d; r5 SF3): a quarter of the slots, so no
// two orgs hold every slot between them. A process with one tenant (the
// node) gives it every slot instead (SetFileReadSlots).
const MaxFileReadsPerTenant = MaxConcurrentFileReads / 4

// FileReadLimiter hands out file-read slots: at most total at once, and at
// most perTenant to one tenant. A slot given back goes to the longest
// waiter whose tenant has room (first in, first out), never to every
// waiter at once (r5 nit: a release woke every waiter to race for one
// slot). Safe for concurrent use.
type FileReadLimiter struct {
	mu        sync.Mutex
	total     int
	perTenant int
	used      int
	byTenant  map[string]int
	waiters   *list.List // of *slotWaiter, oldest first
}

// slotWaiter is one acquire waiting for a slot: granted (under mu) and ch
// closed when release hands it one.
type slotWaiter struct {
	tenant  string
	ch      chan struct{}
	granted bool
}

// NewFileReadLimiter is a limiter of total slots, perTenant of them at most
// for one tenant (each at least 1; perTenant at most total).
func NewFileReadLimiter(total, perTenant int) *FileReadLimiter {
	total = max(total, 1)
	perTenant = min(max(perTenant, 1), total)
	return &FileReadLimiter{total: total, perTenant: perTenant, byTenant: map[string]int{}, waiters: list.New()}
}

// defaultFileReadLimiter is the process's limiter (a view that names none):
// the shared-process split until the binary sets its own
// (SetFileReadSlots).
var defaultFileReadLimiter atomic.Pointer[FileReadLimiter]

func init() {
	defaultFileReadLimiter.Store(NewFileReadLimiter(MaxConcurrentFileReads, MaxFileReadsPerTenant))
}

// SetFileReadSlots sets the process's file-read slots: total at once and
// perTenant for one tenant. A binary calls it once at startup, before it
// serves: the node proxy (one tenant) gives its tenant every slot; a
// process shared by orgs keeps MaxFileReadsPerTenant.
func SetFileReadSlots(total, perTenant int) {
	defaultFileReadLimiter.Store(NewFileReadLimiter(total, perTenant))
}

// room reports whether tenant may take a slot now; mu is held.
func (l *FileReadLimiter) room(tenant string) bool {
	return l.used < l.total && l.byTenant[tenant] < l.perTenant
}

// grant gives tenant a slot; mu is held.
func (l *FileReadLimiter) grant(tenant string) {
	l.used++
	l.byTenant[tenant]++
}

// acquire takes a slot for tenant, waiting at most until deadline (now is
// the caller's clock reading); false when none came free to it in time. A
// caller with room takes a slot at once: the waiters queued before it are
// each blocked by their own tenant's cap (a free slot is handed to the
// first waiter that can take it the moment it is released).
func (l *FileReadLimiter) acquire(tenant string, now, deadline time.Time) bool {
	l.mu.Lock()
	if l.room(tenant) {
		l.grant(tenant)
		l.mu.Unlock()
		return true
	}
	wait := deadline.Sub(now)
	if wait <= 0 {
		l.mu.Unlock()
		return false
	}
	w := &slotWaiter{tenant: tenant, ch: make(chan struct{})}
	e := l.waiters.PushBack(w)
	l.mu.Unlock()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-w.ch:
		return true
	case <-t.C:
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if w.granted {
		// Handed a slot as the timer fired: it is the caller's.
		return true
	}
	l.waiters.Remove(e)
	return false
}

// release gives tenant's slot back and hands it to the oldest waiter whose
// tenant has room.
func (l *FileReadLimiter) release(tenant string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.used--
	if l.byTenant[tenant]--; l.byTenant[tenant] <= 0 {
		delete(l.byTenant, tenant)
	}
	for e := l.waiters.Front(); e != nil && l.used < l.total; {
		next := e.Next()
		if w := e.Value.(*slotWaiter); l.room(w.tenant) {
			l.grant(w.tenant)
			w.granted = true
			close(w.ch)
			l.waiters.Remove(e)
		}
		e = next
	}
}

// held is the slots in use (tests).
func (l *FileReadLimiter) held() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.used
}

// Default FileCache bounds.
const (
	DefaultFileCacheEntries = 256
	DefaultFileCacheBytes   = 16 << 20
)

// FileCache remembers extractions by payload digest (S6). Safe for
// concurrent use. The zero value is not usable: NewFileCache.
//
// One partition (tenant) holds at most a quarter of the entries and of the
// text bytes (r4 nit): past its quota a tenant evicts its own least recently
// used entry, so one org re-sending many distinct files cannot flush every
// other org's entries. The whole cache is still one LRU past its own bounds,
// so with more than four busy tenants an entry can be evicted by another
// tenant's; that costs a re-read, never a wrong result, and the key's
// partition keeps every lookup within one tenant.
type FileCache struct {
	mu         sync.Mutex
	maxEntries int
	maxBytes   int
	partEnt    int // one partition's entry quota
	partBytes  int // one partition's text-byte quota
	bytes      int
	order      *list.List // front: most recently used
	entries    map[fileCacheKey]*list.Element
	parts      map[string]*partUse
}

// partUse is one partition's share of the cache.
type partUse struct{ entries, bytes int }

// fileCacheKey is what an extraction depends on: the payload (its digest
// and encoding: the bytes are a function of both), the media type claimed
// before the bytes were sniffed (the format read follows from it and the
// bytes) and the char bound. partition keeps one tenant's files apart from
// another's on a shared process (an org id on the pooled gateway), so no
// tenant learns from timing that another sent the same file.
type fileCacheKey struct {
	partition string
	sum       [sha256.Size]byte
	base64    bool
	claim     string
	maxChars  int
}

// fileCacheEntry is one remembered read: what the bytes sniffed as (the
// format read and the media label) and the extraction.
type fileCacheEntry struct {
	key    fileCacheKey
	format docextract.Format
	claim  string
	res    docextract.Result
}

// NewFileCache is a cache of at most maxEntries results and maxBytes of
// text (zero or less: the defaults).
func NewFileCache(maxEntries, maxBytes int) *FileCache {
	if maxEntries <= 0 {
		maxEntries = DefaultFileCacheEntries
	}
	if maxBytes <= 0 {
		maxBytes = DefaultFileCacheBytes
	}
	return &FileCache{
		maxEntries: maxEntries, maxBytes: maxBytes,
		partEnt: max(maxEntries/4, 1), partBytes: max(maxBytes/4, 1),
		order: list.New(), entries: map[fileCacheKey]*list.Element{}, parts: map[string]*partUse{},
	}
}

// Len is the number of cached results.
func (c *FileCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (c *FileCache) get(k fileCacheKey) (fileCacheEntry, bool) {
	if c == nil {
		return fileCacheEntry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[k]
	if !ok {
		return fileCacheEntry{}, false
	}
	c.order.MoveToFront(e)
	return *e.Value.(*fileCacheEntry), true
}

// cacheable reports a result that is a function of the bytes alone: not
// one the wall-time bound cut short, whatever the parser made of the part
// it reached (r4 nit: a page walk the deadline stopped read as
// malformed/format and was kept as the file's outcome).
func cacheable(res docextract.Result) bool {
	return !res.Expired && !(res.Status == docextract.StatusPartial && res.Reason == docextract.ReasonTime)
}

func (c *FileCache) put(ent fileCacheEntry) {
	n := len(ent.res.Text)
	if c == nil || !cacheable(ent.res) || n > c.partBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[ent.key]; ok {
		c.order.MoveToFront(e)
		return
	}
	p := c.parts[ent.key.partition]
	if p == nil {
		p = &partUse{}
		c.parts[ent.key.partition] = p
	}
	c.entries[ent.key] = c.order.PushFront(&ent)
	c.bytes += n
	p.entries++
	p.bytes += n
	// The partition's own oldest first, while it is past its quota; then
	// the cache's oldest, while the cache is past its bounds.
	for e := c.order.Back(); e != nil && (p.entries > c.partEnt || p.bytes > c.partBytes); {
		prev := e.Prev()
		if old := e.Value.(*fileCacheEntry); old.key.partition == ent.key.partition {
			c.remove(e)
		}
		e = prev
	}
	for len(c.entries) > c.maxEntries || c.bytes > c.maxBytes {
		c.remove(c.order.Back())
	}
}

// remove drops one entry; mu is held.
func (c *FileCache) remove(e *list.Element) {
	ent := e.Value.(*fileCacheEntry)
	c.order.Remove(e)
	delete(c.entries, ent.key)
	n := len(ent.res.Text)
	c.bytes -= n
	if p := c.parts[ent.key.partition]; p != nil {
		p.entries--
		p.bytes -= n
		if p.entries <= 0 {
			delete(c.parts, ent.key.partition)
		}
	}
}

// FileExtractor reads one file under lim. unread, when not empty, says the
// read did not run to an outcome (an out-of-process read was killed at its
// deadline or past its memory bound, crashed, or answered past its bound):
// the file is then reported "unread:<unread>" (a closed docextract reason,
// time or bytes), never read, and never cached.
type FileExtractor func(in docextract.Input, lim docextract.Limits) (res docextract.Result, unread string)

// inProcessExtractor reads in this process (docextract.Extract).
func inProcessExtractor(in docextract.Input, lim docextract.Limits) (docextract.Result, string) {
	return docextract.Extract(in, lim), ""
}

// fileExtractor is the process's extractor: in process until the binary
// sets the out-of-process one (SetFileExtractor).
var fileExtractor atomic.Pointer[FileExtractor]

// SetFileExtractor sets the process's extractor (nil: in process). A binary
// calls it once at startup, before it serves; the limiter and the cache
// stay in this process whatever the extractor, so a cache hit never runs
// it.
func SetFileExtractor(f FileExtractor) {
	if f == nil {
		fileExtractor.Store(nil)
		return
	}
	fileExtractor.Store(&f)
}

// extractFile reads one file with the process's extractor.
func extractFile(in docextract.Input, lim docextract.Limits) (docextract.Result, string) {
	if f := fileExtractor.Load(); f != nil {
		return (*f)(in, lim)
	}
	return inProcessExtractor(in, lim)
}

// cacheKey is the cache key of f's read under claim and maxChars; false
// when the view keeps no cache or the payload is past the decode bound (it
// is refused undecoded, so it is never hashed).
func (r *fileReader) cacheKey(f *fileRef, claim string, maxChars int) (fileCacheKey, bool) {
	if r.opts.Cache == nil || payloadOversize(f.payload, f.isBase64) {
		return fileCacheKey{}, false
	}
	return fileCacheKey{partition: r.opts.CachePartition, sum: payloadSum(f.payload), base64: f.isBase64, claim: claim, maxChars: maxChars}, true
}

// payloadSum is the SHA-256 of p, hashed through a small buffer rather than
// one copy of the whole payload.
func payloadSum(p string) [sha256.Size]byte {
	h := sha256.New()
	var buf [32 << 10]byte
	for len(p) > 0 {
		n := copy(buf[:], p)
		h.Write(buf[:n])
		p = p[n:]
	}
	var s [sha256.Size]byte
	h.Sum(s[:0])
	return s
}
