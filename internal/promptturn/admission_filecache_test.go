package promptturn

import (
	"reflect"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/docextract"
)

// admission_filecache_test.go - the read limiter (r3 files S7, r4 S-d) and
// the payload-digest cache (S6, r4 S-e). Not parallel: the cache tests swap
// the extractor.

// TestFileReadsWaitForASlot (S7): with every read slot held, a file is not
// read; once its request's file time runs out it is unaccounted
// ("unread:time"), and the slots are all given back after a read.
func TestFileReadsWaitForASlot(t *testing.T) {
	lim := NewFileReadLimiter(1, 1)
	if !lim.acquire("", time.Now(), time.Now()) {
		t.Fatal("the only slot was not free")
	}

	start := time.Unix(1000, 0)
	calls := 0
	opts := ViewOptions{limiter: lim, now: func() time.Time {
		calls++
		if calls == 1 {
			return start
		}
		return start.Add(MaxRequestFileTime - 20*time.Millisecond)
	}}
	began := time.Now()
	got := ReadAttachedFiles([]AttachedFile{{Filename: "a.pdf", Data: b64(testPDF("", "the plan"))}}, opts)
	if len(got.Texts) != 0 || !reflect.DeepEqual(got.Unaccounted, []string{"block:file:application/pdf:unread:time"}) {
		t.Fatalf("with no slot free: %+v", got)
	}
	if time.Since(began) > 2*time.Second {
		t.Fatalf("waited %s for a slot, past the request's file time", time.Since(began))
	}
	lim.release("")
	got = ReadAttachedFiles([]AttachedFile{{Filename: "a.pdf", Data: b64(testPDF("", "the plan"))}}, ViewOptions{limiter: lim})
	if !reflect.DeepEqual(got.Texts, []string{"the plan"}) || lim.held() != 0 {
		t.Fatalf("with a slot free: %+v, slots held %d", got, lim.held())
	}
}

// TestOneTenantCannotHoldEverySlot (r4 S-d): with one org holding its
// share of the slots, its next file waits and is unaccounted while another
// org's file is read at once on a free slot; a slot given back wakes a
// waiter of the org it belongs to.
func TestOneTenantCannotHoldEverySlot(t *testing.T) {
	lim := NewFileReadLimiter(MaxConcurrentFileReads, MaxFileReadsPerTenant)
	now := time.Now()
	for i := 0; i < MaxFileReadsPerTenant; i++ {
		if !lim.acquire("org-a", now, now) {
			t.Fatalf("org-a slot %d not free", i)
		}
	}
	files := []AttachedFile{{Filename: "a.pdf", Data: b64(testPDF("", "the plan"))}}
	start := time.Unix(1000, 0)
	calls := 0
	clock := func() time.Time {
		calls++
		if calls == 1 {
			return start
		}
		return start.Add(MaxRequestFileTime - 20*time.Millisecond)
	}
	got := ReadAttachedFiles(files, ViewOptions{limiter: lim, CachePartition: "org-a", now: clock})
	if !reflect.DeepEqual(got.Unaccounted, []string{"block:file:application/pdf:unread:time"}) {
		t.Fatalf("org-a past its share: %+v", got)
	}
	got = ReadAttachedFiles(files, ViewOptions{limiter: lim, CachePartition: "org-b"})
	if !reflect.DeepEqual(got.Texts, []string{"the plan"}) {
		t.Fatalf("org-b with slots free: %+v", got)
	}
	done := make(chan bool)
	go func() { done <- lim.acquire("org-a", time.Now(), time.Now().Add(5*time.Second)) }()
	time.Sleep(20 * time.Millisecond)
	lim.release("org-a")
	if !<-done {
		t.Fatal("a released org-a slot did not wake org-a's waiter")
	}
	lim.release("org-a")
	lim.release("org-a")
	if lim.held() != 0 {
		t.Fatalf("slots held %d after every release", lim.held())
	}
}

// TestCacheHitTakesNoSlot (r4 S-e): a file the cache remembers is answered
// with every slot held, not unaccounted for want of one.
func TestCacheHitTakesNoSlot(t *testing.T) {
	cache := NewFileCache(0, 0)
	files := []AttachedFile{{Filename: "a.pdf", Data: b64(testPDF("", "the plan"))}}
	first := ReadAttachedFiles(files, ViewOptions{Cache: cache, CachePartition: "org-a", limiter: NewFileReadLimiter(1, 1)})
	busy := NewFileReadLimiter(1, 1)
	if !busy.acquire("org-a", time.Now(), time.Now()) {
		t.Fatal("slot not free")
	}
	start := time.Unix(1000, 0)
	calls := 0
	clock := func() time.Time {
		calls++
		if calls == 1 {
			return start
		}
		return start.Add(MaxRequestFileTime - 20*time.Millisecond)
	}
	got := ReadAttachedFiles(files, ViewOptions{Cache: cache, CachePartition: "org-a", limiter: busy, now: clock})
	if !reflect.DeepEqual(got, first) || !reflect.DeepEqual(got.Texts, []string{"the plan"}) {
		t.Fatalf("cache hit with every slot held: %+v, want %+v", got, first)
	}
}

// TestFileCacheReadsAFileOnce (S6): the same file in two requests sharing a
// cache is parsed once and judged the same; another partition parses again;
// a read the wall-time bound stopped is never cached.
func TestFileCacheReadsAFileOnce(t *testing.T) {
	defer SetFileExtractor(nil)
	calls := 0
	SetFileExtractor(func(in docextract.Input, lim docextract.Limits) (docextract.Result, string) {
		calls++
		return docextract.Extract(in, lim), ""
	})
	cache := NewFileCache(0, 0)
	files := []AttachedFile{{Filename: "a.pdf", Data: b64(testPDF("", "the plan"))}}
	first := ReadAttachedFiles(files, ViewOptions{Cache: cache, CachePartition: "org-a"})
	second := ReadAttachedFiles(files, ViewOptions{Cache: cache, CachePartition: "org-a"})
	if calls != 1 || !reflect.DeepEqual(first, second) || !reflect.DeepEqual(first.Texts, []string{"the plan"}) {
		t.Fatalf("calls %d, first %+v, second %+v", calls, first, second)
	}
	ReadAttachedFiles(files, ViewOptions{Cache: cache, CachePartition: "org-b"})
	if calls != 2 {
		t.Fatalf("another partition read %d times, want parsed again", calls)
	}

	SetFileExtractor(func(docextract.Input, docextract.Limits) (docextract.Result, string) {
		calls++
		return docextract.Result{Text: "x", Status: docextract.StatusPartial, Reason: docextract.ReasonTime}, ""
	})
	timed := NewFileCache(0, 0)
	ReadAttachedFiles(files, ViewOptions{Cache: timed})
	if timed.Len() != 0 {
		t.Fatal("a read stopped by the time bound was cached")
	}
	// r4 nit: a read the deadline cut short is never cached, whatever the
	// parser made of the part it reached.
	SetFileExtractor(func(docextract.Input, docextract.Limits) (docextract.Result, string) {
		return docextract.Result{Status: docextract.StatusMalformed, Reason: docextract.ReasonFormat, Expired: true}, ""
	})
	ReadAttachedFiles(files, ViewOptions{Cache: timed})
	if timed.Len() != 0 {
		t.Fatal("a read the deadline cut short was cached as malformed")
	}
}

// TestFileCachePartitionQuota (r4 nit): one partition re-sending many
// files evicts its own oldest entries, never another partition's.
func TestFileCachePartitionQuota(t *testing.T) {
	c := NewFileCache(8, 1000)
	ent := func(part string, b byte) fileCacheEntry {
		return fileCacheEntry{key: fileCacheKey{partition: part, sum: [32]byte{b}}, res: docextract.Result{Text: "t", Status: docextract.StatusRead}}
	}
	c.put(ent("org-b", 1))
	for b := byte(1); b <= 20; b++ {
		c.put(ent("org-a", b))
	}
	if _, ok := c.get(ent("org-b", 1).key); !ok {
		t.Fatal("org-a's files evicted org-b's entry")
	}
	if c.Len() != 3 {
		t.Fatalf("len %d, want org-a's quota of 2 plus org-b's 1", c.Len())
	}
	if _, ok := c.get(ent("org-a", 20).key); !ok {
		t.Fatal("org-a's newest entry missing")
	}
}

// TestFileCacheEvicts: the cache keeps at most its entries and text bytes,
// dropping the least recently used.
func TestFileCacheEvicts(t *testing.T) {
	c := NewFileCache(8, 40)
	ent := func(b byte, s string) fileCacheEntry {
		// One partition per entry: the whole cache's bounds, not a quota.
		return fileCacheEntry{key: fileCacheKey{partition: string(rune('a' + b)), sum: [32]byte{b}}, res: docextract.Result{Text: s, Status: docextract.StatusRead}}
	}
	for b := byte(1); b <= 8; b++ {
		c.put(ent(b, "a"))
	}
	if _, ok := c.get(ent(1, "").key); !ok {
		t.Fatal("entry 1 missing")
	}
	c.put(ent(9, "a"))
	if _, ok := c.get(ent(2, "").key); ok || c.Len() != 8 {
		t.Fatalf("least recently used not evicted (len %d)", c.Len())
	}
	c.put(ent(10, "dddddddddd"))
	c.put(ent(11, "dddddddddd"))
	c.put(ent(12, "dddddddddd"))
	c.put(ent(13, "dddddddddd"))
	if c.bytes > 40 {
		t.Fatalf("text bound not kept: %d bytes", c.bytes)
	}
	c.put(ent(14, "longer than a partition's quota"))
	if _, ok := c.get(ent(14, "").key); ok {
		t.Fatal("a result over the byte bound was cached")
	}
}
