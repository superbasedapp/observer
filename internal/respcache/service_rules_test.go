package respcache

import (
	"context"
	"sync"
	"testing"
	"time"
)

// size is the number of remembered embeddings.
func (m *embedMemo) size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.m)
}

// TestServeRuleTable has one case per serve row: each mutation of a
// servable entry fails exactly its row.
func TestServeRuleTable(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	r := baseReq()
	d := Derive(exactPolicy(), r)
	ok := serveCheck{
		e: Entry{
			Org: r.Org, Partition: "part", Model: r.Model, PolicyHash: r.PolicyHash, Namespace: NamespaceKey, KeyID: r.KeyID,
			CreatedAt: now.Add(-10 * time.Minute), ExpiresAt: now.Add(50 * time.Minute),
		},
		r: r, d: d, part: "part", now: now, ttl: time.Hour,
	}
	if !entryServes(ok) {
		t.Fatal("a servable entry was refused")
	}
	cases := map[string]func(c *serveCheck){
		"unexpired":         func(c *serveCheck) { c.e.ExpiresAt = now },
		"within_policy_ttl": func(c *serveCheck) { c.ttl = 5 * time.Minute },
		"same_org":          func(c *serveCheck) { c.e.Org = "org2" },
		"same_partition":    func(c *serveCheck) { c.part = "other" },
		"same_model":        func(c *serveCheck) { c.e.Model = "m2" },
		"same_policy":       func(c *serveCheck) { c.e.PolicyHash = "ph2" },
		"same_stream":       func(c *serveCheck) { c.e.Streaming = true },
		"own_namespace":     func(c *serveCheck) { c.e.KeyID = "k2" },
	}
	for _, row := range serveRules {
		mut, found := cases[row.name]
		if !found {
			t.Errorf("serve row %s has no case", row.name)
			continue
		}
		c := ok
		mut(&c)
		if row.ok(c) {
			t.Errorf("serve row %s passed its own failing case", row.name)
		}
		if entryServes(c) {
			t.Errorf("%s: the entry was still served", row.name)
		}
	}
	// A row whose created_at did not parse (the zero time) is never served.
	c := ok
	c.e.CreatedAt = time.Time{}
	if entryServes(c) {
		t.Fatal("an entry with no creation time was served")
	}
}

// TestShortenedTTLAppliesToStoredAnswers: shortening a policy's TTL stops
// serving answers older than the new TTL at once, exact and semantic hits
// alike (W2M-60 D4); the rule deletes nothing, so a lengthened TTL serves the
// row again within its own expiry.
func TestShortenedTTLAppliesToStoredAnswers(t *testing.T) {
	p := semanticPolicy()
	p.TTL = time.Hour
	h := newHarness(t, p, vecEmbed(map[string][]float32{"q": {1, 0, 0}}))
	h.store1(reqText("q one"), okOutcome(answer))
	h.clk.add(10 * time.Minute)
	if _, ok := h.lookup(reqText("q one")); !ok {
		t.Fatal("missed inside the TTL")
	}
	short := p
	short.TTL = 5 * time.Minute
	h.store.putPolicy("org1", "", short, salt) // same salt: the stored key still matches
	h.svc.ForgetPolicy("org1")
	if _, ok := h.lookup(reqText("q one")); ok {
		t.Fatal("an exact hit older than the shortened TTL was served")
	}
	if _, ok := h.lookup(reqText("q two")); ok {
		t.Fatal("a semantic hit older than the shortened TTL was served")
	}
	h.store.putPolicy("org1", "", p, salt)
	h.svc.ForgetPolicy("org1")
	if _, ok := h.lookup(reqText("q one")); !ok {
		t.Fatal("the row was lost: the TTL rule must only refuse, never delete")
	}
}

// countingEmbed counts embeddings calls.
type countingEmbed struct {
	mu    sync.Mutex
	calls int
	inner Embedder
}

func (c *countingEmbed) embed(ctx context.Context, org, keyID, model, text string) ([]float32, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return c.inner(ctx, org, keyID, model, text)
}

func (c *countingEmbed) n() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// TestSemanticEmbedsOnlyWhenItCanMatchAndOnce: the semantic lookup makes no
// embeddings call for a partition with no candidate, and a store reuses the
// embedding its own lookup paid for (W2M-60 D5).
func TestSemanticEmbedsOnlyWhenItCanMatchAndOnce(t *testing.T) {
	ce := &countingEmbed{inner: vecEmbed(map[string][]float32{
		"stored": {1, 0, 0},
		"close":  {0.99, 0.05, 0},
		"far":    {0.5, 0.866, 0},
	})}
	h := newHarness(t, semanticPolicy(), ce.embed)
	steps := []struct {
		name  string
		do    func() bool
		hit   bool
		calls int
	}{
		{"miss on an empty partition makes no call", func() bool { _, ok := h.lookup(reqText("stored question")); return ok }, false, 0},
		{"the first store embeds once", func() bool { return h.store1(reqText("stored question"), okOutcome(answer)).Stored }, true, 1},
		{"an exact hit makes no call", func() bool { _, ok := h.lookup(reqText("stored question")); return ok }, true, 1},
		{"a semantic lookup with a candidate embeds", func() bool { _, ok := h.lookup(reqText("close question")); return ok }, true, 2},
		{"a semantic miss embeds", func() bool { _, ok := h.lookup(reqText("far question")); return ok }, false, 3},
		{"its store reuses that embedding", func() bool { return h.store1(reqText("far question"), okOutcome(answer)).Stored }, true, 3},
		{"another model's partition is empty: no call", func() bool {
			r := reqText("close question")
			r.Model = "m2"
			_, ok := h.lookup(r)
			return ok
		}, false, 3},
	}
	for _, s := range steps {
		if got := s.do(); got != s.hit {
			t.Fatalf("%s: result %t, want %t", s.name, got, s.hit)
		}
		if got := ce.n(); got != s.calls {
			t.Fatalf("%s: %d embeddings calls, want %d", s.name, got, s.calls)
		}
	}
	if h.svc.Index().Len() != 2 {
		t.Fatalf("index holds %d vectors, want 2", h.svc.Index().Len())
	}
	// A remembered embedding is reused only for a while.
	h.clk.add(embedMemoTTL + time.Minute)
	if !h.store1(reqText("close question"), okOutcome(answer)).Stored || ce.n() != 4 {
		t.Fatalf("a stale remembered embedding was reused: %d calls", ce.n())
	}
}

func TestIndexHas(t *testing.T) {
	now := time.Now()
	x := NewIndex(0)
	x.Add(IndexEntry{Org: "o", Partition: "p", Expires: now.Add(time.Minute), Candidate: Candidate{KeyHash: "a", Model: "m", PolicyHash: "ph", Vector: []float32{1}}})
	cases := []struct {
		part, model, ph string
		at              time.Time
		want            bool
	}{
		{"p", "m", "ph", now, true},
		{"q", "m", "ph", now, false},
		{"p", "m2", "ph", now, false},
		{"p", "m", "ph2", now, false},
		{"p", "m", "ph", now.Add(time.Minute), false},
	}
	for _, c := range cases {
		if got := x.Has(c.part, c.model, c.ph, c.at); got != c.want {
			t.Errorf("Has(%s,%s,%s,%s) = %t, want %t", c.part, c.model, c.ph, c.at, got, c.want)
		}
	}
	var nilIndex *Index
	if nilIndex.Has("p", "m", "ph", now) {
		t.Fatal("a nil index has candidates")
	}
}

func TestEmbedMemoBounded(t *testing.T) {
	m := newEmbedMemo()
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	for i := 0; i < embedMemoCapacity+10; i++ {
		m.put(newMemoKey("o", "e", string(rune('a'+i%26))+string(rune('A'+i/26))), []float32{float32(i)}, now)
	}
	if m.size() != embedMemoCapacity {
		t.Fatalf("memo holds %d, capacity %d", m.size(), embedMemoCapacity)
	}
	if _, ok := m.get(newMemoKey("o", "e", "aA"), now); ok {
		t.Fatal("the oldest embedding was not dropped")
	}
	k := newMemoKey("o", "e", "fresh")
	m.put(k, []float32{1}, now)
	if _, ok := m.get(k, now.Add(embedMemoTTL)); ok {
		t.Fatal("an embedding was reused past its TTL")
	}
	if _, ok := m.get(k, now.Add(-time.Second)); ok {
		t.Fatal("an embedding was reused before it was made (clock went back)")
	}
	m.put(newMemoKey("o2", "e", "x"), []float32{1}, now)
	m.forgetOrg("o")
	if m.size() != 1 {
		t.Fatalf("forgetOrg left %d embeddings, want o2's 1", m.size())
	}
}

// TestServiceForget: Forget always drops the org's cached policy, and the
// vectors and remembered embeddings only when the write purged.
func TestServiceForget(t *testing.T) {
	ce := &countingEmbed{inner: vecEmbed(map[string][]float32{"q": {1, 0, 0}})}
	h := newHarness(t, semanticPolicy(), ce.embed)
	h.store1(reqText("q one"), okOutcome(answer))
	h.svc.Forget("org1", "", "", false)
	if h.svc.Index().Len() != 1 || h.svc.vecs.size() != 1 {
		t.Fatalf("a no-purge forget dropped vectors: index %d memo %d", h.svc.Index().Len(), h.svc.vecs.size())
	}
	// The policy cache was dropped: a policy turned off is seen at once.
	h.store.putPolicy("org1", "", DefaultPolicy(), salt)
	h.svc.Forget("org1", "", "", false)
	if _, ok := h.lookup(reqText("q one")); ok {
		t.Fatal("served after the policy went off and was forgotten")
	}
	h.svc.Forget("org1", "svc", "", true)
	if h.svc.Index().Len() != 0 || h.svc.vecs.size() != 0 {
		t.Fatalf("a purge forget kept vectors: index %d memo %d", h.svc.Index().Len(), h.svc.vecs.size())
	}
}

func TestForgetLink(t *testing.T) {
	var nilLink *ForgetLink
	nilLink.Set(nil)
	nilLink.Forget("o", "", "", true) // no panic, nothing to call
	l := NewForgetLink()
	l.Forget("o", "", "", true) // unset: nothing
	var got []string
	l.Set(func(org, service, keyID string, vectors bool) {
		got = append(got, org+"|"+service+"|"+keyID)
		if !vectors {
			got = append(got, "no-vectors")
		}
	})
	l.Forget("o", "svc", "k", true)
	l.Forget("o", "", "", false)
	if len(got) != 3 || got[0] != "o|svc|k" || got[1] != "o||" || got[2] != "no-vectors" {
		t.Fatalf("forwarded %v", got)
	}
	l.Set(nil)
	l.Forget("o", "", "", true)
	if len(got) != 3 {
		t.Fatal("an unset link still forwarded")
	}
}
