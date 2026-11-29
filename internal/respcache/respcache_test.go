package respcache

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const salt = "0123456789abcdef0123456789abcdef"

var baseBody = []byte(`{"model":"m1","temperature":0,"messages":[{"role":"user","content":"What is 2+2?"}]}`)

func baseReq() Request {
	return Request{
		Org: "org1", KeyID: "k1", Service: "svc", Model: "m1", PolicyHash: "ph1",
		Endpoint: "/v1/chat/completions", Kind: "openai_compatible", Body: baseBody,
	}
}

func exactPolicy() Policy {
	p := DefaultPolicy()
	p.Mode = ModeExact
	return p
}

func okOutcome(body string) Outcome {
	return Outcome{
		StatusCode: 200, ContentType: "application/json", Body: []byte(body), Terminal: true,
		Usage: Usage{InputTokens: 10, OutputTokens: 5},
	}
}

const answer = `{"id":"x","model":"m1","choices":[{"message":{"role":"assistant","content":"4"},"finish_reason":"stop"}]}`

type harness struct {
	t     *testing.T
	store *memStore
	clk   *clock
	svc   *Service
	embed Embedder
}

func newHarness(t *testing.T, p Policy, embed Embedder) *harness {
	t.Helper()
	h := &harness{t: t, store: newMemStore(), clk: &clock{t: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}, embed: embed}
	h.store.putPolicy("org1", "", p, salt)
	h.store.putPolicy("org2", "", p, salt)
	svc, err := NewService(Config{Store: h.store, Sealer: fakeSealer{}, Price: flatPrice, Embed: embed, Now: h.clk.now})
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	return h
}

func (h *harness) store1(r Request, o Outcome) StoreResult {
	h.t.Helper()
	res, err := h.svc.Store(context.Background(), r, o)
	if err != nil {
		h.t.Fatalf("Store: %v", err)
	}
	return res
}

func (h *harness) lookup(r Request) (Hit, bool) {
	h.t.Helper()
	hit, ok, err := h.svc.Lookup(context.Background(), r)
	if err != nil {
		h.t.Fatalf("Lookup: %v", err)
	}
	return hit, ok
}

func TestPolicyValidateRules(t *testing.T) {
	ok := DefaultPolicy()
	cases := []struct {
		rule string
		mut  func(*Policy)
	}{
		{"mode", func(p *Policy) { p.Mode = "fuzzy" }},
		{"namespace", func(p *Policy) { p.Namespace = "global" }},
		{"ttl", func(p *Policy) { p.TTL = 30 * time.Second }},
		{"ttl", func(p *Policy) { p.TTL = 31 * 24 * time.Hour }},
		{"write_rate", func(p *Policy) { p.WriteRatePerMinute = 0 }},
		{"write_rate", func(p *Policy) { p.WriteRatePerMinute = MaxWriteRatePerMinute + 1 }},
		{"similarity_floor", func(p *Policy) { p.SimilarityFloor = 0.5 }},
		{"similarity_floor", func(p *Policy) { p.SimilarityFloor = 1.01 }},
		{"embed_model_required", func(p *Policy) { p.Mode = ModeExactSemantic }},
		{"embed_model_shape", func(p *Policy) { p.EmbedModel = "a\nb" }},
	}
	if err := ok.Validate(); err != nil {
		t.Fatalf("default policy refused: %v", err)
	}
	if len(cases) < len(policyRules) {
		t.Fatalf("a policy rule has no case")
	}
	for _, c := range cases {
		p := ok
		c.mut(&p)
		var v *ValidationError
		if err := p.Validate(); !errors.As(err, &v) || v.Rule != c.rule {
			t.Errorf("rule %s: got %v", c.rule, err)
		}
	}
}

func TestCacheOffByDefault(t *testing.T) {
	if DefaultPolicy().Enabled() || (Policy{}).Enabled() {
		t.Fatal("the default and zero policies must be off")
	}
	// An org with no policy row stores nothing and serves nothing.
	store := newMemStore()
	svc, _ := NewService(Config{Store: store, Sealer: fakeSealer{}, Price: flatPrice})
	res, err := svc.Store(context.Background(), baseReq(), okOutcome(answer))
	if err != nil || res.Stored || res.Reason != SkipOff {
		t.Fatalf("store with no policy: %+v %v", res, err)
	}
	if len(store.writes) != 0 {
		t.Fatal("a body was written with the cache off")
	}
	if _, ok, _ := svc.Lookup(context.Background(), baseReq()); ok {
		t.Fatal("a hit with the cache off")
	}
	// An org whose policy is written but off behaves the same.
	store.putPolicy("org1", "", DefaultPolicy(), salt)
	res, _ = svc.Store(context.Background(), baseReq(), okOutcome(answer))
	if res.Stored {
		t.Fatal("stored under an off policy")
	}
}

// TestCacheKeyRules has one case per normalization and key rule (review
// F-15): same says whether the variant must share the base request's key.
func TestCacheKeyRules(t *testing.T) {
	p := exactPolicy()
	base := Derive(p, baseReq())
	if !base.Cacheable {
		t.Fatalf("base not cacheable: %s", base.Reason)
	}
	withBody := func(b string) func(*Request) { return func(r *Request) { r.Body = []byte(b) } }
	cases := []struct {
		name   string
		mut    func(*Request)
		pol    func(*Policy)
		same   bool
		reason string // non-empty: the variant is not cacheable for this reason
	}{
		{name: "key_order_ignored", mut: withBody(`{"messages":[{"content":"What is 2+2?","role":"user"}],"temperature":0,"model":"m1"}`), same: true},
		{name: "whitespace_ignored", mut: withBody("{ \"model\": \"m1\",\n \"temperature\": 0, \"messages\": [ {\"role\": \"user\", \"content\": \"What is 2+2?\"} ] }"), same: true},
		{name: "user_field_dropped", mut: withBody(`{"model":"m1","temperature":0,"user":"u-9","messages":[{"role":"user","content":"What is 2+2?"}]}`), same: true},
		{name: "metadata_dropped", mut: withBody(`{"model":"m1","temperature":0,"metadata":{"a":"b"},"messages":[{"role":"user","content":"What is 2+2?"}]}`), same: true},
		{name: "stream_options_dropped", mut: withBody(`{"model":"m1","temperature":0,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"What is 2+2?"}]}`), same: true},
		{name: "stream_field_folded_into_flag", mut: withBody(`{"model":"m1","temperature":0,"stream":true,"messages":[{"role":"user","content":"What is 2+2?"}]}`), same: true},
		{name: "stream_flag_changes_key", mut: func(r *Request) { r.Streaming = true }},
		{name: "text_changes_key", mut: withBody(`{"model":"m1","temperature":0,"messages":[{"role":"user","content":"What is 3+3?"}]}`)},
		{name: "parameter_changes_key", mut: withBody(`{"model":"m1","temperature":0,"max_tokens":5,"messages":[{"role":"user","content":"What is 2+2?"}]}`)},
		{name: "org_changes_key", mut: func(r *Request) { r.Org = "org2" }},
		{name: "app_key_changes_key", mut: func(r *Request) { r.KeyID = "k2" }},
		{name: "end_user_changes_key", mut: func(r *Request) { r.EndUserHash = "eu-a" }},
		{name: "model_changes_key", mut: func(r *Request) { r.Model = "m2" }},
		{name: "policy_hash_changes_key", mut: func(r *Request) { r.PolicyHash = "ph2" }},
		{name: "endpoint_changes_key", mut: func(r *Request) { r.Endpoint = "/v1/responses" }},
		{name: "kind_changes_key", mut: func(r *Request) { r.Kind = "anthropic" }},
		{name: "temperature_absent_is_sampling", mut: withBody(`{"model":"m1","messages":[{"role":"user","content":"What is 2+2?"}]}`), reason: ReasonSampling},
		{name: "temperature_nonzero_is_sampling", mut: withBody(`{"model":"m1","temperature":0.7,"messages":[{"role":"user","content":"What is 2+2?"}]}`), reason: ReasonSampling},
		{name: "sampling_opt_in_caches", mut: withBody(`{"model":"m1","temperature":0.7,"messages":[{"role":"user","content":"What is 2+2?"}]}`), pol: func(p *Policy) { p.AllowSampling = true }},
		{name: "gemini_generation_config_temperature", mut: withBody(`{"generationConfig":{"temperature":0},"contents":[{"role":"user","parts":[{"text":"What is 2+2?"}]}]}`)},
		{name: "body_not_json", mut: withBody(`not json`), reason: ReasonBodyNotJSON},
		{name: "body_two_documents", mut: withBody(`{"temperature":0}{"temperature":0}`), reason: ReasonBodyNotJSON},
		{name: "body_too_large", mut: withBody(`{"temperature":0,"x":"` + strings.Repeat("a", MaxNormalizedBytes) + `"}`), reason: ReasonBodyTooLarge},
		{name: "no_app_key", mut: func(r *Request) { r.KeyID = "" }, reason: ReasonNoKey},
		{name: "no_model", mut: func(r *Request) { r.Model = "" }, reason: ReasonNoModel},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, pol := baseReq(), p
			c.mut(&r)
			if c.pol != nil {
				c.pol(&pol)
			}
			d := Derive(pol, r)
			if c.reason != "" {
				if d.Cacheable || d.Reason != c.reason {
					t.Fatalf("want uncacheable %s, got cacheable=%t reason=%s", c.reason, d.Cacheable, d.Reason)
				}
				return
			}
			if !d.Cacheable {
				t.Fatalf("not cacheable: %s", d.Reason)
			}
			same := KeyHash([]byte(salt), d.Material) == KeyHash([]byte(salt), base.Material)
			if same != c.same {
				t.Fatalf("same key = %t, want %t", same, c.same)
			}
		})
	}
	// The salt keys the digest: another salt, another key.
	if KeyHash([]byte("another-salt-0123456789"), base.Material) == KeyHash([]byte(salt), base.Material) {
		t.Fatal("the key hash does not depend on the salt")
	}
	// Text-only differences stay in one semantic partition; parameters do not.
	t2 := baseReq()
	t2.Body = []byte(`{"model":"m1","temperature":0,"messages":[{"role":"user","content":"What's two plus two?"}]}`)
	if string(Derive(p, t2).Partition) != string(base.Partition) {
		t.Fatal("a text-only change moved the semantic partition")
	}
	t3 := baseReq()
	t3.Body = []byte(`{"model":"m1","temperature":0,"max_tokens":9,"messages":[{"role":"user","content":"What is 2+2?"}]}`)
	if string(Derive(p, t3).Partition) == string(base.Partition) {
		t.Fatal("a parameter change kept the semantic partition")
	}
}

func TestNoCrossTenantHit(t *testing.T) {
	h := newHarness(t, exactPolicy(), nil)
	if res := h.store1(baseReq(), okOutcome(answer)); !res.Stored {
		t.Fatalf("not stored: %s", res.Reason)
	}
	if _, ok := h.lookup(baseReq()); !ok {
		t.Fatal("no hit for the same request")
	}
	other := baseReq()
	other.Org = "org2"
	if _, ok := h.lookup(other); ok {
		t.Fatal("org2 was served org1's answer")
	}
}

func TestNoCrossUserHit(t *testing.T) {
	for _, ns := range []Namespace{NamespaceKey, NamespaceService} {
		t.Run(string(ns), func(t *testing.T) {
			p := exactPolicy()
			p.Namespace = ns
			h := newHarness(t, p, nil)
			a := baseReq()
			a.EndUserHash, a.EndUserVerified = "hmac-user-a", true
			h.store1(a, okOutcome(answer))
			if _, ok := h.lookup(a); !ok {
				t.Fatal("user A missed their own answer")
			}
			b := a
			b.EndUserHash = "hmac-user-b"
			if _, ok := h.lookup(b); ok {
				t.Fatal("user B was served user A's answer")
			}
			anon := a
			anon.EndUserHash, anon.EndUserVerified = "", false
			if _, ok := h.lookup(anon); ok {
				t.Fatal("a request with no end user was served user A's answer")
			}
		})
	}
}

func TestNoCrossKeyHitWithoutSharedNamespace(t *testing.T) {
	h := newHarness(t, exactPolicy(), nil)
	h.store1(baseReq(), okOutcome(answer))
	k2 := baseReq()
	k2.KeyID = "k2"
	if _, ok := h.lookup(k2); ok {
		t.Fatal("key k2 was served key k1's answer in the per-key namespace")
	}
	// A shared namespace with a verified end user does share across keys
	// of the service.
	p := exactPolicy()
	p.Namespace = NamespaceService
	hs := newHarness(t, p, nil)
	a := baseReq()
	a.EndUserHash, a.EndUserVerified = "hmac-user-a", true
	hs.store1(a, okOutcome(answer))
	a2 := a
	a2.KeyID = "k2"
	if _, ok := hs.lookup(a2); !ok {
		t.Fatal("the opt-in shared namespace did not share across the service's keys")
	}
	other := a2
	other.Service = "other-svc"
	if _, ok := hs.lookup(other); ok {
		t.Fatal("a shared entry crossed services")
	}
}

func TestUnverifiedEndUserNotInSharedKey(t *testing.T) {
	p := exactPolicy()
	p.Namespace = NamespaceService
	r := baseReq()
	r.EndUserHash, r.EndUserVerified = "hmac-user-a", false
	d := Derive(p, r)
	if d.Shared || d.Scope != "key:k1" {
		t.Fatalf("an unverified end user entered a shared key: scope %s", d.Scope)
	}
	// So another key presenting the same unverified header misses.
	h := newHarness(t, p, nil)
	h.store1(r, okOutcome(answer))
	r2 := r
	r2.KeyID = "k2"
	if _, ok := h.lookup(r2); ok {
		t.Fatal("an unverified end-user header crossed keys")
	}
	if _, ok := h.lookup(r); !ok {
		t.Fatal("the writing key missed its own entry")
	}
}

// vecEmbed embeds a text by a fixed table, else by its length (so the
// tests choose similarities).
func vecEmbed(table map[string][]float32) Embedder {
	return func(_ context.Context, _, _, _ string, text string) ([]float32, error) {
		for k, v := range table {
			if strings.Contains(text, k) {
				return v, nil
			}
		}
		return []float32{float32(len(text)), 1, 0}, nil
	}
}

func semanticPolicy() Policy {
	p := DefaultPolicy()
	p.Mode, p.EmbedModel = ModeExactSemantic, "embed-1"
	return p
}

func reqText(text string) Request {
	r := baseReq()
	r.Body = []byte(`{"model":"m1","temperature":0,"messages":[{"role":"user","content":"` + text + `"}]}`)
	return r
}

func TestSemanticFloor(t *testing.T) {
	embed := vecEmbed(map[string][]float32{
		"stored":  {1, 0, 0},
		"close":   {0.99, 0.05, 0}, // ~0.9987
		"farther": {0.9, 0.43, 0},  // ~0.902
		"far":     {0.5, 0.866, 0}, // 0.5
	})
	h := newHarness(t, semanticPolicy(), embed)
	h.store1(reqText("stored question"), okOutcome(answer))
	if hit, ok := h.lookup(reqText("close question")); !ok || !hit.Semantic || hit.Similarity < DefaultSimilarityFloor {
		t.Fatalf("no semantic hit above the floor: %+v %t", hit, ok)
	}
	if _, ok := h.lookup(reqText("farther question")); ok {
		t.Fatal("a match below the policy floor was served")
	}
	if _, ok := h.lookup(reqText("far question")); ok {
		t.Fatal("a far match was served")
	}
	// BestMatch never goes below the global floor, whatever it is asked.
	if _, ok := BestMatch([]float32{1, 0}, "m", "p", []Candidate{{KeyHash: "a", Model: "m", PolicyHash: "p", Vector: []float32{0.5, 0.866}}}, 0.1); ok {
		t.Fatal("BestMatch served below MinSimilarityFloor")
	}
}

func TestSemanticNeverAcrossModelsOrPolicies(t *testing.T) {
	embed := vecEmbed(map[string][]float32{"q": {1, 0, 0}})
	h := newHarness(t, semanticPolicy(), embed)
	h.store1(reqText("q one"), okOutcome(answer))
	if _, ok := h.lookup(reqText("q two")); !ok {
		t.Fatal("identical vectors in one partition did not match")
	}
	m2 := reqText("q two")
	m2.Model = "m2"
	if _, ok := h.lookup(m2); ok {
		t.Fatal("a semantic hit crossed models")
	}
	p2 := reqText("q two")
	p2.PolicyHash = "ph2"
	if _, ok := h.lookup(p2); ok {
		t.Fatal("a semantic hit crossed policy hashes")
	}
	k2 := reqText("q two")
	k2.KeyID = "k2"
	if _, ok := h.lookup(k2); ok {
		t.Fatal("a semantic hit crossed keys without a shared namespace")
	}
	// The pure check, apart from the partition.
	cands := []Candidate{{KeyHash: "a", Model: "m2", PolicyHash: "p", Vector: []float32{1, 0}}, {KeyHash: "b", Model: "m", PolicyHash: "p2", Vector: []float32{1, 0}}}
	if _, ok := BestMatch([]float32{1, 0}, "m", "p", cands, 0.95); ok {
		t.Fatal("BestMatch matched another model or policy")
	}
}

func TestWriteRateLimitPerKey(t *testing.T) {
	p := exactPolicy()
	p.WriteRatePerMinute = 2
	h := newHarness(t, p, nil)
	stored := 0
	for i := 0; i < 4; i++ {
		if h.store1(reqText(fmt.Sprintf("q%d", i)), okOutcome(answer)).Stored {
			stored++
		}
	}
	if stored != 2 {
		t.Fatalf("stored %d in one minute at a rate of 2", stored)
	}
	// Another key has its own allowance.
	r := reqText("other key")
	r.KeyID = "k2"
	if !h.store1(r, okOutcome(answer)).Stored {
		t.Fatal("key k2 was limited by key k1's writes")
	}
	// A minute later k1 may write again.
	h.clk.add(61 * time.Second)
	if !h.store1(reqText("later"), okOutcome(answer)).Stored {
		t.Fatal("the write rate did not recover after a minute")
	}
}

func TestRefusalsAndFlaggedAnswersNotStored(t *testing.T) {
	mk := func(f func(*Outcome)) Outcome { o := okOutcome(answer); f(&o); return o }
	cases := []struct {
		reason string
		o      Outcome
		stream bool
	}{
		{SkipStatus, mk(func(o *Outcome) { o.StatusCode = 500 }), false},
		{SkipIncomplete, mk(func(o *Outcome) { o.Terminal = false }), false},
		{SkipIncomplete, mk(func(o *Outcome) { o.Aborted = true }), false},
		{SkipGuardFlagged, mk(func(o *Outcome) { o.GuardFlagged = true }), false},
		{SkipEmpty, mk(func(o *Outcome) { o.Body = nil }), false},
		{SkipTooLarge, mk(func(o *Outcome) { o.Body = make([]byte, MaxStoredBodyBytes+1) }), false},
		{SkipNoUsage, mk(func(o *Outcome) { o.Usage = Usage{} }), false},
		{SkipShape, mk(func(o *Outcome) { o.Streaming = true }), false},
		{SkipRefusal, mk(func(o *Outcome) {
			o.Body = []byte(`{"model":"m1","choices":[{"message":{"refusal":"I can't help with that."},"finish_reason":"stop"}]}`)
		}), false},
		{SkipRefusal, mk(func(o *Outcome) {
			o.Body = []byte(`{"model":"m1","choices":[{"message":{"content":""},"finish_reason":"content_filter"}]}`)
		}), false},
		{SkipRefusal, mk(func(o *Outcome) { o.Body = []byte(`{"model":"m1","stop_reason":"refusal","content":[]}`) }), false},
		{SkipRefusal, mk(func(o *Outcome) { o.Body = []byte(`not json`) }), false},
		{SkipTruncated, mk(func(o *Outcome) {
			o.Body = []byte(`{"model":"m1","choices":[{"message":{"content":"4"},"finish_reason":"length"}]}`)
		}), false},
		{SkipTruncated, mk(func(o *Outcome) { o.Body = []byte(`{"model":"m1","stop_reason":"max_tokens"}`) }), false},
		{SkipTruncated, mk(func(o *Outcome) { o.Body = []byte(`{"model":"m1","status":"incomplete"}`) }), false},
		// Anthropic's pause_turn: a server-tool turn to be continued, never
		// a whole answer (W2M-61 ruling 3).
		{SkipTruncated, mk(func(o *Outcome) {
			o.Body = []byte(`{"model":"m1","content":[{"type":"text","text":"searching"}],"stop_reason":"pause_turn"}`)
		}), false},
		{SkipTruncated, mk(func(o *Outcome) {
			o.Streaming = true
			o.Body = []byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"m1\"}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"}}\n\n")
		}), true},
		{SkipTruncated, mk(func(o *Outcome) {
			o.Streaming = true
			o.Body = []byte("data: {\"model\":\"m1\",\"choices\":[{\"delta\":{\"content\":\"4\"},\"finish_reason\":null}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"length\"}]}\n\ndata: [DONE]\n\n")
		}), true},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		seen[c.reason] = true
		if ok, why := StoreDecision(c.o, c.stream); ok || why != c.reason {
			t.Errorf("%s: StoreDecision = %t %s", c.reason, ok, why)
		}
	}
	for _, r := range storeRules {
		if !seen[r.reason] {
			t.Errorf("storage rule %s has no case", r.reason)
		}
	}
	// A clean streamed answer is storable.
	clean := okOutcome("")
	clean.Streaming = true
	clean.Body = []byte("data: {\"model\":\"m1\",\"choices\":[{\"delta\":{\"content\":\"4\"},\"finish_reason\":null}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	if ok, why := StoreDecision(clean, true); !ok {
		t.Fatalf("a clean stream was refused: %s", why)
	}
	// Through the service, a flagged answer writes nothing.
	h := newHarness(t, exactPolicy(), nil)
	if h.store1(baseReq(), mk(func(o *Outcome) { o.GuardFlagged = true })).Stored || len(h.store.writes) != 0 {
		t.Fatal("a guard-flagged answer was stored")
	}
}

func TestStoredModelRules(t *testing.T) {
	cases := []struct{ req, ans, model, rule string }{
		{"m1", "", "", ModelUnknown},
		{"m1", "m1", "m1", ModelRequested},
		{"gpt-4o", "gpt-4o-2024-08-06", "gpt-4o", ModelSnapshot},
		{"claude-x", "claude-x-20241022", "claude-x", ModelSnapshot},
		{"gemini-2.0-flash", "gemini-2.0-flash-001", "gemini-2.0-flash", ModelSnapshot},
		{"gpt-4o", "gpt-4o-mini", "gpt-4o-mini", ModelOther},
		{"m1", "fallback-m", "fallback-m", ModelOther},
	}
	for _, c := range cases {
		if m, r := StoredModel(c.req, c.ans); m != c.model || r != c.rule {
			t.Errorf("StoredModel(%s,%s) = %s %s, want %s %s", c.req, c.ans, m, r, c.model, c.rule)
		}
	}
	// A fallback model's answer is stored under that model, so a request
	// for the first model never gets it.
	h := newHarness(t, exactPolicy(), nil)
	res := h.store1(baseReq(), okOutcome(`{"model":"fallback-m","choices":[{"message":{"content":"4"},"finish_reason":"stop"}]}`))
	if !res.Stored {
		t.Fatalf("not stored: %s", res.Reason)
	}
	if _, ok := h.lookup(baseReq()); ok {
		t.Fatal("a fallback model's answer was served for the first model")
	}
	fb := baseReq()
	fb.Model = "fallback-m"
	if _, ok := h.lookup(fb); !ok {
		t.Fatal("the fallback model's own request missed")
	}
	if h.store1(baseReq(), okOutcome(`{"choices":[{"message":{"content":"4"},"finish_reason":"stop"}]}`)).Reason != SkipModel {
		t.Fatal("an answer naming no model was stored")
	}
}

func TestUnpricedNotStored(t *testing.T) {
	h := newHarness(t, exactPolicy(), nil)
	r := baseReq()
	r.Model = "unpriced-model"
	res := h.store1(r, okOutcome(`{"model":"unpriced-model","choices":[{"message":{"content":"4"},"finish_reason":"stop"}]}`))
	if res.Stored || res.Reason != SkipUnpriced {
		t.Fatalf("an unpriced answer: %+v", res)
	}
}

func TestHitCarriesRecordedUsageAndCost(t *testing.T) {
	h := newHarness(t, exactPolicy(), nil)
	o := okOutcome(answer)
	o.Usage = Usage{InputTokens: 100, OutputTokens: 40, CacheReadTokens: 7}
	h.store1(baseReq(), o)
	hit, ok := h.lookup(baseReq())
	if !ok {
		t.Fatal("no hit")
	}
	if hit.Usage != o.Usage || hit.CostUSD != float64(o.Usage.Billable())*1e-6 || string(hit.Body) != answer || hit.StatusCode != 200 {
		t.Fatalf("hit does not carry the recorded answer: %+v", hit)
	}
}

func TestTTLAndPurge(t *testing.T) {
	p := semanticPolicy()
	p.TTL = 5 * time.Minute
	embed := vecEmbed(map[string][]float32{"q": {1, 0, 0}})
	h := newHarness(t, p, embed)
	h.store1(reqText("q one"), okOutcome(answer))
	h.clk.add(4 * time.Minute)
	if _, ok := h.lookup(reqText("q one")); !ok {
		t.Fatal("missed inside the TTL")
	}
	h.clk.add(2 * time.Minute)
	if _, ok := h.lookup(reqText("q one")); ok {
		t.Fatal("served after the TTL")
	}
	if _, ok := h.lookup(reqText("q two")); ok {
		t.Fatal("the semantic tier served after the TTL")
	}
	// The next store sweeps the expired entry.
	h.store1(reqText("fresh"), okOutcome(answer))
	if len(h.store.entries) != 1 {
		t.Fatalf("expired entries kept: %d", len(h.store.entries))
	}
	// Purge: the store's rows and the index's vectors for the scope go.
	h.store1(reqText("q three"), okOutcome(answer))
	other := reqText("q four")
	other.KeyID = "k2"
	h.store1(other, okOutcome(answer))
	h.store.purge("org1", "", "k1")
	if n := h.svc.Index().Purge("org1", "", "k1"); n == 0 {
		t.Fatal("no vector purged for key k1")
	}
	if _, ok := h.lookup(reqText("q three")); ok {
		t.Fatal("served after a purge")
	}
	if _, ok := h.lookup(other); !ok {
		t.Fatal("a purge of key k1 removed key k2's entry")
	}
}

func TestPolicyChangeAndSaltRotation(t *testing.T) {
	h := newHarness(t, exactPolicy(), nil)
	h.store1(baseReq(), okOutcome(answer))
	// A new salt (the admin's purge-all) makes every old key miss.
	h.store.putPolicy("org1", "", exactPolicy(), "a-completely-different-salt-value")
	h.svc.ForgetPolicy("org1")
	if _, ok := h.lookup(baseReq()); ok {
		t.Fatal("an entry stored under the old salt was served")
	}
	// Turning the policy off stops serving at once (after the policy TTL).
	h.store.putPolicy("org1", "", DefaultPolicy(), salt)
	h.svc.ForgetPolicy("org1")
	if _, ok := h.lookup(baseReq()); ok {
		t.Fatal("served with the policy off")
	}
}

func TestIndexBounded(t *testing.T) {
	x := NewIndex(3)
	exp := time.Now().Add(time.Hour)
	for i := 0; i < 5; i++ {
		x.Add(IndexEntry{Org: "o", Partition: "p", Expires: exp, Candidate: Candidate{KeyHash: fmt.Sprint(i), Model: "m", Vector: []float32{1, float32(i)}}})
	}
	if x.Len() != 3 {
		t.Fatalf("index holds %d, capacity 3", x.Len())
	}
	if _, ok := x.Search("p", "m", "", []float32{1, 0}, 0.999, time.Now()); ok {
		t.Fatal("the oldest vector was not evicted")
	}
}

// TestCacheStaleHitRateAndLatency is the brief's measured test: it reports
// the stale-hit rate (a hit served past its TTL or after its purge; must be
// zero) and the in-process hit latency over an in-memory store. The numbers
// are not a publishable benchmark: no database, no network, no guard.
func TestCacheStaleHitRateAndLatency(t *testing.T) {
	p := exactPolicy()
	p.TTL = time.Minute
	h := newHarness(t, p, nil)
	const n = 400
	for i := 0; i < n; i++ {
		r := reqText(fmt.Sprintf("q%d", i))
		r.KeyID = fmt.Sprintf("k%d", i%50)
		h.store1(r, okOutcome(answer))
	}
	var (
		hits, stale, lookups int
		total                time.Duration
	)
	for step := 0; step < 4; step++ {
		for i := 0; i < n; i++ {
			r := reqText(fmt.Sprintf("q%d", i))
			r.KeyID = fmt.Sprintf("k%d", i%50)
			start := time.Now()
			_, ok := h.lookup(r)
			total += time.Since(start)
			lookups++
			if ok {
				hits++
				if step >= 2 || (step == 1 && i%50 == 0) {
					stale++
				}
			}
		}
		switch step {
		case 0:
			h.store.purge("org1", "", "k0")
		case 1:
			h.clk.add(2 * time.Minute)
		}
	}
	rate := float64(stale) / float64(hits)
	t.Logf("non-publishable: %d lookups, %d hits, stale-hit rate %.4f, mean hit-path latency %s (in-memory store)", lookups, hits, rate, total/time.Duration(lookups))
	if stale != 0 {
		t.Fatalf("%d stale hits", stale)
	}
}
