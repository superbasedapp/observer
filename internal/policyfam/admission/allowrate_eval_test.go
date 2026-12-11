package admission

import (
	"fmt"
	"testing"
	"time"
)

func TestAllowListDenialTable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		allow     *AllowList
		model     string
		models    []string
		provider  string
		criterion string
	}{
		{name: "nil list", allow: nil, model: "x"},
		{name: "empty lists", allow: &AllowList{}, model: "x"},
		{name: "model exact", allow: &AllowList{Models: []string{"gpt-5-nano"}}, model: "GPT-5-Nano"},
		{name: "model glob", allow: &AllowList{Models: []string{"claude-*"}}, model: "claude-haiku-5-5"},
		{name: "star any", allow: &AllowList{Models: []string{"*"}}, model: "anything"},
		{name: "model miss", allow: &AllowList{Models: []string{"gpt-5-nano"}}, model: "gpt-5", criterion: CriterionAllowModel},
		{name: "no model on call", allow: &AllowList{Models: []string{"gpt-5-nano"}}, criterion: CriterionAllowModel},
		{name: "fallback model not allowed", allow: &AllowList{Models: []string{"gpt-5-nano"}}, model: "gpt-5-nano", models: []string{"gpt-5"}, criterion: CriterionAllowModel},
		{name: "fallback only", allow: &AllowList{Models: []string{"gpt-*"}}, models: []string{"", "gpt-5"}},
		{name: "provider ok", allow: &AllowList{Providers: []string{"openai"}}, provider: "OpenAI"},
		{name: "provider miss", allow: &AllowList{Providers: []string{"openai"}}, provider: "anthropic", criterion: CriterionAllowProvider},
		{name: "no provider on call", allow: &AllowList{Providers: []string{"openai"}}, criterion: CriterionAllowProvider},
		{name: "model checked before provider", allow: &AllowList{Models: []string{"m"}, Providers: []string{"p"}}, model: "x", provider: "y", criterion: CriterionAllowModel},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			crit, reason, denied := AllowListDenial(tc.allow, tc.model, tc.models, tc.provider)
			if denied != (tc.criterion != "") || crit != tc.criterion {
				t.Fatalf("got (%q, %v), want %q", crit, denied, tc.criterion)
			}
			if denied && reason == "" {
				t.Fatal("a deny carries a reason")
			}
		})
	}
}

// TestAllowListDenialNoModelReason pins finding E2E-13: a call that names no
// model and a call naming a model off the list share the criterion
// allow.model but not the reason, so the app's developer reads which one to
// fix (their admit() call, or the policy or model choice).
func TestAllowListDenialNoModelReason(t *testing.T) {
	t.Parallel()
	list := &AllowList{Models: []string{"gpt-5-nano"}}
	cases := []struct {
		name   string
		model  string
		models []string
		reason string
	}{
		{"no model at all", "", nil, ReasonAllowModelUnnamed},
		{"blank model and blank fallbacks", "  ", []string{"", " "}, ReasonAllowModelUnnamed},
		{"model off the list", "gpt-5", nil, ReasonAllowModel},
		{"fallback off the list", "gpt-5-nano", []string{"gpt-5"}, ReasonAllowModel},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			crit, reason, denied := AllowListDenial(list, tc.model, tc.models, "")
			if !denied || crit != CriterionAllowModel || reason != tc.reason {
				t.Fatalf("got (%q, %q, %v), want (%q, %q, true)", crit, reason, denied, CriterionAllowModel, tc.reason)
			}
		})
	}
	if ReasonAllowModelUnnamed == ReasonAllowModel {
		t.Fatal("the no-model reason must differ from the not-allowed reason")
	}
}

func TestSelectorMatchesTable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		sel  *Selector
		s    SelectorSubject
		want bool
	}{
		{name: "nil", sel: nil, want: true},
		{name: "service match", sel: &Selector{Services: []string{"Checkout"}}, s: SelectorSubject{Service: "checkout"}, want: true},
		{name: "service miss", sel: &Selector{Services: []string{"checkout"}}, s: SelectorSubject{Service: "search"}},
		{name: "empty value never narrows", sel: &Selector{Services: []string{"checkout"}}, want: true},
		{name: "star", sel: &Selector{Keys: []string{"*"}}, s: SelectorSubject{Key: "k1"}, want: true},
		{name: "models fallback", sel: &Selector{Models: []string{"m2"}}, s: SelectorSubject{Model: "m1", Models: []string{"m2"}}, want: true},
		{name: "models miss", sel: &Selector{Models: []string{"m3"}}, s: SelectorSubject{Model: "m1", Models: []string{"m2"}}},
		{name: "tags any", sel: &Selector{Tags: []string{"beta"}}, s: SelectorSubject{Tags: []string{"x", "beta"}}, want: true},
		{name: "tags none listed", sel: &Selector{Tags: []string{"beta"}}, s: SelectorSubject{Tags: []string{"x"}}},
		{name: "and across dims", sel: &Selector{Services: []string{"a"}, Keys: []string{"k"}}, s: SelectorSubject{Service: "a", Key: "z"}},
	}
	for _, tc := range cases {
		if got := SelectorMatches(tc.sel, tc.s); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestInstanceRateLimiter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	l := &InstanceRateLimiter{Now: func() time.Time { return now }}
	r := InstanceRate{Requests: 2, WindowSeconds: 10}
	for i := 0; i < 2; i++ {
		if ok, _ := l.Take("k", r); !ok {
			t.Fatalf("request %d refused", i)
		}
	}
	ok, wait := l.Take("k", r)
	if ok || wait <= 0 || wait > 5*time.Second {
		t.Fatalf("third: ok=%v wait=%v", ok, wait)
	}
	if ok, _ := l.Take("other", r); !ok {
		t.Fatal("buckets are per key")
	}
	now = now.Add(5 * time.Second)
	if ok, _ := l.Take("k", r); !ok {
		t.Fatal("refilled after half the window")
	}
	// A changed rate starts a fresh bucket.
	if ok, _ := l.Take("k", InstanceRate{Requests: 1, WindowSeconds: 60}); !ok {
		t.Fatal("new rate, new bucket")
	}
	if ok, _ := l.Take("k", InstanceRate{}); !ok {
		t.Fatal("zero rate admits")
	}
	if RetryAfterMillis(time.Microsecond) != 1 || RetryAfterMillis(1500*time.Microsecond) != 2 {
		t.Fatal("RetryAfterMillis rounds up, at least 1")
	}
}

// TestInstanceRateLimiterScopesPerOrg is review M2's first part: each org
// (scope) holds its own buckets under its own cap, so one tenant filling its
// table on a pooled server never resets or evicts another tenant's buckets.
func TestInstanceRateLimiterScopesPerOrg(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	l := &InstanceRateLimiter{Now: func() time.Time { return now }, MaxBucketsPerScope: 8}
	r := InstanceRate{Requests: 1, WindowSeconds: 3600}
	victim := RateKey{Scope: "org-a", Principal: "k"}
	if ok, _ := l.TakeKey(victim, r); !ok {
		t.Fatal("first request refused")
	}
	// Another org churns far past its cap.
	for i := 0; i < 100; i++ {
		l.TakeKey(RateKey{Scope: "org-b", Principal: fmt.Sprintf("k%d", i)}, r)
	}
	if ok, _ := l.TakeKey(victim, r); ok {
		t.Fatal("org-b's churn reset org-a's spent bucket")
	}
	// The same key name in another org is another bucket.
	if ok, _ := l.TakeKey(RateKey{Scope: "org-c", Principal: "k"}, r); !ok {
		t.Fatal("buckets are per org")
	}
}

// TestInstanceRateLimiterEvictsLRU is review M2's second part: past a cap
// only the least recently used bucket goes, never the whole table, so a
// recently used spent bucket stays spent while new keys arrive.
func TestInstanceRateLimiterEvictsLRU(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	l := &InstanceRateLimiter{Now: func() time.Time { return now }, MaxBucketsPerScope: 4}
	r := InstanceRate{Requests: 1, WindowSeconds: 3600}
	hot := RateKey{Scope: "org", Principal: "hot"}
	l.TakeKey(hot, r)
	for i := 0; i < 50; i++ {
		// The hot key stays recently used between every new key.
		if ok, _ := l.TakeKey(hot, r); ok {
			t.Fatalf("round %d: the hot spent bucket was reset", i)
		}
		l.TakeKey(RateKey{Scope: "org", Principal: fmt.Sprintf("cold%d", i)}, r)
	}
	// The table cap holds too: a whole-table bound evicts LRU, not all.
	g := &InstanceRateLimiter{Now: func() time.Time { return now }, MaxBuckets: 3}
	g.TakeKey(hot, r)
	for i := 0; i < 10; i++ {
		if ok, _ := g.TakeKey(hot, r); ok {
			t.Fatalf("round %d: the table cap reset the hot bucket", i)
		}
		g.TakeKey(RateKey{Scope: fmt.Sprintf("o%d", i), Principal: "x"}, r)
	}
}

// TestInstanceRateLimiterCapsInstancesPerKey is review M2's third part:
// rotating random instance ids cannot mint a fresh full bucket each time.
// Past the per-key instance cap a new id draws from the key's shared bucket,
// so the key's total stays bounded; an instance bucket that has refilled
// gives its slot to a new id (dropping a full bucket grants nothing).
func TestInstanceRateLimiterCapsInstancesPerKey(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	l := &InstanceRateLimiter{Now: func() time.Time { return now }, MaxInstancesPerPrincipal: 2}
	r := InstanceRate{Requests: 1, WindowSeconds: 3600}
	admitted := 0
	for i := 0; i < 100; i++ {
		if ok, _ := l.TakeKey(RateKey{Scope: "org", Principal: "k", Instance: fmt.Sprintf("%016x", i)}, r); ok {
			admitted++
		}
	}
	// Two instance buckets plus the shared one: (cap + 1) x the rate.
	if admitted != 3 {
		t.Fatalf("rotating ids admitted %d requests, want 3", admitted)
	}
	// Another key is not affected.
	if ok, _ := l.TakeKey(RateKey{Scope: "org", Principal: "k2", Instance: "0000000000000001"}, r); !ok {
		t.Fatal("the cap is per key")
	}
	// Once an instance bucket has refilled, a new id takes its slot.
	now = now.Add(time.Hour)
	if ok, _ := l.TakeKey(RateKey{Scope: "org", Principal: "k", Instance: "ffffffffffffffff"}, r); !ok {
		t.Fatal("a refilled instance bucket did not give its slot to a new id")
	}
	if ok, _ := l.TakeKey(RateKey{Scope: "org", Principal: "k", Instance: "fffffffffffffffe"}, r); !ok {
		t.Fatal("a second refilled slot was not reclaimed")
	}
	if ok, _ := l.TakeKey(RateKey{Scope: "org", Principal: "k", Instance: "fffffffffffffffd"}, r); !ok {
		t.Fatal("the shared bucket had refilled too")
	}
	if ok, _ := l.TakeKey(RateKey{Scope: "org", Principal: "k", Instance: "fffffffffffffffc"}, r); ok {
		t.Fatal("past the cap a new id must draw from the spent shared bucket")
	}
}
