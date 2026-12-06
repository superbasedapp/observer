package promptturn

import (
	"encoding/base64"
	"reflect"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/docextract"
)

// admission_filecache_r5_test.go - the v1.49 round-5 limiter and extractor
// seams: a slot given back goes to the oldest waiter only (nit), two
// tenants never hold every slot (SF3), a one-tenant process gives its
// tenant every slot (nit), and a read that did not run to an outcome (an
// out-of-process child killed or crashed) is unread and never cached.

// TestReleaseHandsTheSlotToTheOldestWaiter (r5 nit): one release wakes one
// waiter, the oldest, never every waiter to race for the slot.
func TestReleaseHandsTheSlotToTheOldestWaiter(t *testing.T) {
	lim := NewFileReadLimiter(1, 1)
	now := time.Now()
	if !lim.acquire("", now, now) {
		t.Fatal("the only slot was not free")
	}
	got := make(chan string, 2)
	wait := func(name string) {
		if lim.acquire("", time.Now(), time.Now().Add(5*time.Second)) {
			got <- name
		}
	}
	go wait("first")
	time.Sleep(30 * time.Millisecond)
	go wait("second")
	time.Sleep(30 * time.Millisecond)
	lim.release("")
	if w := <-got; w != "first" {
		t.Fatalf("the slot went to %s, want the oldest waiter", w)
	}
	select {
	case w := <-got:
		t.Fatalf("one release woke %s too", w)
	case <-time.After(50 * time.Millisecond):
	}
	lim.release("")
	if w := <-got; w != "second" {
		t.Fatalf("the next slot went to %s", w)
	}
	lim.release("")
	if lim.held() != 0 {
		t.Fatalf("slots held %d after every release", lim.held())
	}
}

// TestReleaseSkipsAWaiterAtItsTenantCap: a waiter whose tenant is at its
// cap does not block a later waiter of another tenant.
func TestReleaseSkipsAWaiterAtItsTenantCap(t *testing.T) {
	lim := NewFileReadLimiter(2, 1)
	now := time.Now()
	if !lim.acquire("org-a", now, now) || !lim.acquire("org-b", now, now) {
		t.Fatal("slots not free")
	}
	a := make(chan bool, 1)
	go func() { a <- lim.acquire("org-a", time.Now(), time.Now().Add(300*time.Millisecond)) }()
	time.Sleep(30 * time.Millisecond)
	c := make(chan bool, 1)
	go func() { c <- lim.acquire("org-c", time.Now(), time.Now().Add(5*time.Second)) }()
	time.Sleep(30 * time.Millisecond)
	lim.release("org-b")
	if !<-c {
		t.Fatal("org-c did not get the slot org-b gave back")
	}
	if <-a {
		t.Fatal("org-a got a second slot past its cap")
	}
}

// TestTwoTenantsCannotHoldEverySlot (r5 SF3): the per-tenant share is a
// quarter of the slots, so two orgs at their share leave half the slots to
// the others.
func TestTwoTenantsCannotHoldEverySlot(t *testing.T) {
	if 2*MaxFileReadsPerTenant >= MaxConcurrentFileReads {
		t.Fatalf("two tenants hold %d of %d slots", 2*MaxFileReadsPerTenant, MaxConcurrentFileReads)
	}
	lim := NewFileReadLimiter(MaxConcurrentFileReads, MaxFileReadsPerTenant)
	now := time.Now()
	for _, org := range []string{"org-a", "org-b"} {
		for i := 0; i < MaxFileReadsPerTenant; i++ {
			if !lim.acquire(org, now, now) {
				t.Fatalf("%s slot %d not free", org, i)
			}
		}
		if lim.acquire(org, now, now) {
			t.Fatalf("%s took a slot past its share", org)
		}
	}
	if !lim.acquire("org-c", now, now) {
		t.Fatal("a third org found no slot")
	}
}

// TestOneTenantProcessGetsEverySlot (r5 nit): the node proxy has one tenant
// (the empty one) and gives it every slot.
func TestOneTenantProcessGetsEverySlot(t *testing.T) {
	defer SetFileReadSlots(MaxConcurrentFileReads, MaxFileReadsPerTenant)
	SetFileReadSlots(MaxConcurrentFileReads, MaxConcurrentFileReads)
	lim := defaultFileReadLimiter.Load()
	now := time.Now()
	for i := 0; i < MaxConcurrentFileReads; i++ {
		if !lim.acquire("", now, now) {
			t.Fatalf("slot %d not free to the one tenant", i)
		}
	}
	for i := 0; i < MaxConcurrentFileReads; i++ {
		lim.release("")
	}
}

// TestUnreadExtractionIsUnreadAndNeverCached (r5 out-of-process): a read
// the extractor reports as not run to an outcome (the child killed at its
// deadline or past its memory bound) is "unread:<reason>", carries no text
// whatever came back, and is never cached; the next request reads again.
func TestUnreadExtractionIsUnreadAndNeverCached(t *testing.T) {
	defer SetFileExtractor(nil)
	calls := 0
	for _, reason := range []string{docextract.ReasonTime, docextract.ReasonBytes} {
		SetFileExtractor(func(docextract.Input, docextract.Limits) (docextract.Result, string) {
			calls++
			return docextract.Result{Text: "half a read", Status: docextract.StatusRead}, reason
		})
		cache := NewFileCache(0, 0)
		files := []AttachedFile{{Filename: "a.pdf", Data: b64(testPDF("", "the plan"))}}
		got := ReadAttachedFiles(files, ViewOptions{Cache: cache, CachePartition: "org-a"})
		want := []string{"block:file:application/pdf:unread:" + reason}
		if len(got.Texts) != 0 || !reflect.DeepEqual(got.Unaccounted, want) {
			t.Fatalf("%s: got %+v, want no text and %v", reason, got, want)
		}
		if cache.Len() != 0 {
			t.Fatalf("%s: an unread file was cached", reason)
		}
		before := calls
		ReadAttachedFiles(files, ViewOptions{Cache: cache, CachePartition: "org-a"})
		if calls != before+1 {
			t.Fatalf("%s: the next request did not read again", reason)
		}
	}
}

// TestTextOnlyReadsInProcess (v1.49 r6 nit): under FilesTextOnly a plain
// text file is a bounded, metered text decode read in this process; the
// out-of-process extractor is never started for it.
func TestTextOnlyReadsInProcess(t *testing.T) {
	defer SetFileExtractor(nil)
	calls := 0
	SetFileExtractor(func(in docextract.Input, lim docextract.Limits) (docextract.Result, string) {
		calls++
		return docextract.Extract(in, lim), ""
	})
	files := []AttachedFile{{Filename: "a.txt", MediaType: "text/plain", Data: base64.StdEncoding.EncodeToString([]byte("the plan"))}}
	got := ReadAttachedFiles(files, ViewOptions{Files: FilesTextOnly})
	if calls != 0 || len(got.Texts) != 1 || got.Texts[0] != "the plan" {
		t.Fatalf("text-only: extractor calls %d, texts %q", calls, got.Texts)
	}
	ReadAttachedFiles(files, ViewOptions{})
	if calls != 1 {
		t.Fatalf("every format: extractor calls %d, want 1", calls)
	}
}
