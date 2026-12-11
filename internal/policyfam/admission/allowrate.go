package admission

import (
	"container/list"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

// allowrate.go holds the decision-D1 admission.input fields of the AI Apps
// governance seam (docs/plans/ai-apps-seam-build-contract-2026-12-02.md,
// section 2.5): allow.models, allow.providers and rate.per_instance. This
// file owns their validation (lintAllowRate), their agent-version rows and
// the pure evaluation primitives every Go enforcement point shares
// (AllowListDenial, SelectorMatches, InstanceRateLimiter): the org check
// (internal/orgserver/appadmit) calls them; the edge engine
// (internal/obs/admission) carries the same rule and should delegate here
// once the lanes merge, so the matcher has one owner. The engines decide
// WHEN to apply them (layer order, mode, caching).

// AllowlistRateAgentVersion is the first agent release that decodes the D1
// fields: the first release after 1.47.0 (npm/observer/package.json when the
// seam was built). The merge step sets it to the release that ships them.
// A node below it is not served a body using them and keeps its previous
// document (agentversion.go).
const AllowlistRateAgentVersion = "1.48.0"

// allowlistRateAgentVersionRows is the version table's D1 part, one row per
// D1 wire key (TestAllowlistRateFieldsHaveAgentVersionRows pins coverage).
var allowlistRateAgentVersionRows = []agentVersionRow{
	{"allow", AllowlistRateAgentVersion, func(b BodyV1) bool { return b.Allow != nil }},
	{"rate", AllowlistRateAgentVersion, func(b BodyV1) bool { return b.Rate != nil }},
}

// usesAllowlistRate reports whether b uses any D1 field (the
// admission.allowlist_rate capability, sdkcaps.go).
func usesAllowlistRate(b BodyV1) bool {
	for _, r := range allowlistRateAgentVersionRows {
		if r.uses(b) {
			return true
		}
	}
	return false
}

// AllowEntryProblem returns why an allow.models / allow.providers entry can
// never be used, or "" when it can. An entry is a case-insensitive name,
// optionally ending in one "*" (a prefix glob); "*" alone matches anything.
// A "*" anywhere but the end is refused rather than silently matched
// literally.
func AllowEntryProblem(entry string) string {
	e := strings.TrimSpace(entry)
	if e == "" {
		return "empty entry"
	}
	if i := strings.Index(e, "*"); i >= 0 && i != len(e)-1 {
		return fmt.Sprintf("entry %q has a * that is not at the end (only a trailing * prefix glob is supported)", entry)
	}
	return ""
}

// lintAllowRate is the D1 part of LintFor.
func lintAllowRate(in PolicyInput) []Issue {
	var issues []Issue
	if a := in.Allow; a != nil {
		if len(a.Models) == 0 && len(a.Providers) == 0 {
			issues = append(issues, Issue{Message: "allow has no models and no providers: it constrains nothing"})
		}
		for _, row := range []struct {
			where   string
			entries []string
		}{{"allow.models", a.Models}, {"allow.providers", a.Providers}} {
			for _, e := range row.entries {
				if msg := AllowEntryProblem(e); msg != "" {
					issues = append(issues, Issue{Message: row.where + ": " + msg, Fatal: true})
				}
			}
		}
	}
	if r := in.RatePerInstance; r != nil {
		if r.Requests <= 0 {
			issues = append(issues, Issue{Message: fmt.Sprintf("rate.per_instance.requests must be at least 1, got %d", r.Requests), Fatal: true})
		}
		if r.WindowSeconds <= 0 || r.WindowSeconds > MaxRateWindowSeconds {
			issues = append(issues, Issue{Message: fmt.Sprintf("rate.per_instance.window_seconds must be 1..%d, got %d", MaxRateWindowSeconds, r.WindowSeconds), Fatal: true})
		}
	}
	return issues
}

// Criterion ids and end-user reasons of the D1 checks (contract 2.5). The
// reasons are what an app's user reads; each names the next step. A call
// that names no model and a call naming a model off the list share the
// criterion allow.model but not the reason (finding E2E-13): the first is
// fixed in the app's code (name the model; pass it to admit()), the second
// in the policy or the model choice. The reason is an END USER's text, so it
// names no developer step: the dashboard's verdict drawer tells the
// developer to pass the model to admit() (web2 ALLOW_MODEL_UNNAMED).
const (
	CriterionAllowModel    = "allow.model"
	CriterionAllowProvider = "allow.provider"
	CriterionRateInstance  = "rate.instance"

	ReasonAllowModel        = "This model is not allowed for this app."
	ReasonAllowModelUnnamed = "This request named no model, and this app allows only listed models."
	ReasonAllowProvider     = "This provider is not allowed for this app."
	ReasonRateInstance      = "Too many requests from this app instance; retry shortly."
)

// AllowEntryMatches reports whether one allow-list entry admits v:
// case-insensitive, an entry ending in "*" matching every value that starts
// with the rest ("*" alone matches anything). An empty v never matches.
func AllowEntryMatches(entry, v string) bool {
	e := strings.ToLower(strings.TrimSpace(entry))
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || e == "" {
		return false
	}
	if strings.HasSuffix(e, "*") {
		return strings.HasPrefix(v, strings.TrimSuffix(e, "*"))
	}
	return e == v
}

func allowListAdmits(list []string, v string) bool {
	for _, e := range list {
		if AllowEntryMatches(e, v) {
			return true
		}
	}
	return false
}

// AllowListDenial checks a call against a policy's allow-list (decision D1).
// It returns the criterion and reason of the deny, and true, when the call's
// model or provider is not allowed; an empty list is no constraint. Every
// model the call may run on (model and each non-empty models entry) must be
// allowed, and a call naming no model (no provider) is denied by a non-empty
// list, a model list answering ReasonAllowModelUnnamed. Models are checked
// before providers.
func AllowListDenial(a *AllowList, model string, models []string, provider string) (criterion, reason string, denied bool) {
	if a == nil {
		return "", "", false
	}
	if len(a.Models) > 0 {
		var all []string
		for _, m := range append([]string{model}, models...) {
			if strings.TrimSpace(m) != "" {
				all = append(all, m)
			}
		}
		if len(all) == 0 {
			return CriterionAllowModel, ReasonAllowModelUnnamed, true
		}
		for _, m := range all {
			if !allowListAdmits(a.Models, m) {
				return CriterionAllowModel, ReasonAllowModel, true
			}
		}
	}
	if len(a.Providers) > 0 && !allowListAdmits(a.Providers, provider) {
		return CriterionAllowProvider, ReasonAllowProvider, true
	}
	return "", "", false
}

// SelectorSubject is what a request is for a policy's applies_to selector.
type SelectorSubject struct {
	Service string
	Key     string
	Model   string
	Models  []string
	Tags    []string
}

// SelectorMatches reports whether a policy scoped by sel applies to s: each
// non-empty list constrains its dimension (case-insensitive, "*" any); an
// empty request value never narrows; services, keys and models (Model, else
// any of Models) are ANDed; tags match when any request tag is listed. It is
// the rule of internal/obs/admission.SelectorApplies (pipeline.go), stated
// here so the org check needs no engine import (contract 2.5 applies_to row).
func SelectorMatches(sel *Selector, s SelectorSubject) bool {
	if sel == nil {
		return true
	}
	one := func(list []string, v string) bool {
		v = strings.TrimSpace(v)
		if len(list) == 0 || v == "" {
			return true
		}
		for _, x := range list {
			x = strings.TrimSpace(x)
			if x == "*" || strings.EqualFold(x, v) {
				return true
			}
		}
		return false
	}
	models := one(sel.Models, s.Model)
	for _, m := range s.Models {
		if models {
			break
		}
		if strings.TrimSpace(m) != "" {
			models = one(sel.Models, m)
		}
	}
	if !one(sel.Services, s.Service) || !one(sel.Keys, s.Key) || !models {
		return false
	}
	if len(sel.Tags) == 0 || len(s.Tags) == 0 {
		return true
	}
	for _, t := range s.Tags {
		if one(sel.Tags, t) {
			return true
		}
	}
	return false
}

// InstanceRateLimiter holds rate.per_instance token buckets for one running
// process. It is not a global rate: each process (each org-server replica,
// each edge process) holds its own buckets. Safe for concurrent use; the
// zero value is ready. Now overrides the clock in tests.
//
// A bucket is named by a RateKey (review M2): its Scope (the tenant: the org
// on a pooled server), its Principal (the key, and the policy hash, whose
// rate it is) and its Instance (the running SDK process; "" is the
// principal's shared bucket).
//
//   - Each scope holds its own buckets under its own cap
//     (MaxBucketsPerScope), so one tenant filling its table never touches
//     another's; past a cap the least recently used bucket is evicted, never
//     the whole table.
//   - A principal holds at most MaxInstancesPerPrincipal instance buckets in
//     its scope. A new instance id beyond that first reclaims an instance
//     bucket that has refilled (dropping a full bucket changes nothing), and
//     otherwise draws from the principal's shared bucket, so rotating random
//     instance ids never mints a fresh full bucket per id: a principal can
//     draw at most (MaxInstancesPerPrincipal + 1) x its rate per process.
//   - MaxScopes and MaxBuckets bound the whole table; past them the least
//     recently used scope (or that scope's least recently used bucket) is
//     evicted.
//
// A zero cap field takes its Default* value.
type InstanceRateLimiter struct {
	Now func() time.Time

	MaxScopes                int
	MaxBuckets               int
	MaxBucketsPerScope       int
	MaxInstancesPerPrincipal int

	mu       sync.Mutex
	scopes   map[string]*rateScope
	scopeLRU *list.List // *rateScope, front = most recently used
	total    int
}

// RateKey names one rate.per_instance bucket (InstanceRateLimiter).
type RateKey struct {
	// Scope is the tenant ("" for a single-tenant process).
	Scope string
	// Principal is whose rate it is: the key and the policy hash.
	Principal string
	// Instance is the running process ("" is the principal's shared
	// bucket, also the fallback past MaxInstancesPerPrincipal).
	Instance string
}

// Default caps of an InstanceRateLimiter.
const (
	// DefaultMaxRateScopes bounds the tenants a limiter holds buckets for.
	DefaultMaxRateScopes = 4096
	// DefaultMaxRateBuckets bounds the whole table.
	DefaultMaxRateBuckets = 65536
	// MaxRateBuckets is the default per-scope cap (one tenant's buckets).
	MaxRateBuckets = 4096
	// DefaultMaxRateInstances is the default instance buckets per principal.
	DefaultMaxRateInstances = 32
)

type rateScope struct {
	name      string
	lru       *list.List // *rateBucket, front = most recently used
	byKey     map[string]*list.Element
	instances map[string]map[string]*list.Element // principal -> instance -> bucket
	elem      *list.Element
}

type rateBucket struct {
	principal, instance string
	tokens              float64
	last                time.Time
	rate                InstanceRate
}

func capOr(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

// Take draws one request from the bucket named key (a single-scope,
// instance-less caller: the machine edge) under r. See TakeKey.
func (l *InstanceRateLimiter) Take(key string, r InstanceRate) (bool, time.Duration) {
	return l.TakeKey(RateKey{Principal: key}, r)
}

// TakeKey draws one request from k's bucket under r. It reports whether the
// request fits and, when it does not, how long until the next one would. A
// rate with no requests or no window admits everything. A changed rate
// starts a fresh bucket.
func (l *InstanceRateLimiter) TakeKey(k RateKey, r InstanceRate) (bool, time.Duration) {
	if r.Requests <= 0 || r.WindowSeconds <= 0 {
		return true, 0
	}
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.scopes == nil {
		l.scopes, l.scopeLRU = map[string]*rateScope{}, list.New()
	}
	sc := l.scope(k.Scope)
	inst := k.Instance
	if inst != "" && sc.byKey[bucketKey(k.Principal, inst)] == nil && len(sc.instances[k.Principal]) >= capOr(l.MaxInstancesPerPrincipal, DefaultMaxRateInstances) {
		if !l.reclaimRefilled(sc, k.Principal, r, now) {
			inst = "" // past the cap: the principal's shared bucket
		}
	}
	b := l.bucket(sc, k.Principal, inst, r, now)
	perSec := float64(r.Requests) / float64(r.WindowSeconds)
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = math.Min(float64(r.Requests), b.tokens+el*perSec)
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / perSec * float64(time.Second))
}

func bucketKey(principal, instance string) string { return principal + "\x00" + instance }

// scope returns name's scope, made most recently used; a new scope past
// MaxScopes evicts the least recently used one whole.
func (l *InstanceRateLimiter) scope(name string) *rateScope {
	if sc := l.scopes[name]; sc != nil {
		l.scopeLRU.MoveToFront(sc.elem)
		return sc
	}
	for len(l.scopes) >= capOr(l.MaxScopes, DefaultMaxRateScopes) {
		l.dropScope(l.scopeLRU.Back().Value.(*rateScope))
	}
	sc := &rateScope{name: name, lru: list.New(), byKey: map[string]*list.Element{}, instances: map[string]map[string]*list.Element{}}
	sc.elem = l.scopeLRU.PushFront(sc)
	l.scopes[name] = sc
	return sc
}

func (l *InstanceRateLimiter) dropScope(sc *rateScope) {
	l.total -= sc.lru.Len()
	l.scopeLRU.Remove(sc.elem)
	delete(l.scopes, sc.name)
}

// bucket returns the principal's bucket for inst in sc, made most recently
// used, creating it (full) when absent, evicting least recently used
// buckets past the per-scope and table caps.
func (l *InstanceRateLimiter) bucket(sc *rateScope, principal, inst string, r InstanceRate, now time.Time) *rateBucket {
	key := bucketKey(principal, inst)
	if e := sc.byKey[key]; e != nil {
		sc.lru.MoveToFront(e)
		b := e.Value.(*rateBucket)
		if b.rate != r {
			*b = rateBucket{principal: principal, instance: inst, tokens: float64(r.Requests), last: now, rate: r}
		}
		return b
	}
	for sc.lru.Len() >= capOr(l.MaxBucketsPerScope, MaxRateBuckets) {
		l.evict(sc, sc.lru.Back())
	}
	for l.total >= capOr(l.MaxBuckets, DefaultMaxRateBuckets) {
		victim := l.scopeLRU.Back().Value.(*rateScope)
		if victim == sc && sc.lru.Len() == 0 {
			break
		}
		l.evict(victim, victim.lru.Back())
		if victim != sc && victim.lru.Len() == 0 {
			l.dropScope(victim)
		}
	}
	b := &rateBucket{principal: principal, instance: inst, tokens: float64(r.Requests), last: now, rate: r}
	e := sc.lru.PushFront(b)
	sc.byKey[key] = e
	if inst != "" {
		set := sc.instances[principal]
		if set == nil {
			set = map[string]*list.Element{}
			sc.instances[principal] = set
		}
		set[inst] = e
	}
	l.total++
	return b
}

// evict removes one bucket from sc.
func (l *InstanceRateLimiter) evict(sc *rateScope, e *list.Element) {
	if e == nil {
		return
	}
	b := e.Value.(*rateBucket)
	sc.lru.Remove(e)
	delete(sc.byKey, bucketKey(b.principal, b.instance))
	if b.instance != "" {
		if set := sc.instances[b.principal]; set != nil {
			delete(set, b.instance)
			if len(set) == 0 {
				delete(sc.instances, b.principal)
			}
		}
	}
	l.total--
}

// reclaimRefilled drops one of the principal's instance buckets that a new
// bucket would equal (refilled to full under r, or holding a stale rate), so
// an idle process's slot passes to a new one without granting anything a
// reused id would not. It reports whether one was dropped.
func (l *InstanceRateLimiter) reclaimRefilled(sc *rateScope, principal string, r InstanceRate, now time.Time) bool {
	perSec := float64(r.Requests) / float64(r.WindowSeconds)
	for _, e := range sc.instances[principal] {
		b := e.Value.(*rateBucket)
		if b.rate != r || b.tokens+now.Sub(b.last).Seconds()*perSec >= float64(r.Requests) {
			l.evict(sc, e)
			return true
		}
	}
	return false
}

// RetryAfterMillis rounds a rate wait up to whole milliseconds, at least 1.
func RetryAfterMillis(wait time.Duration) int64 {
	ms := int64(math.Ceil(float64(wait) / float64(time.Millisecond)))
	if ms < 1 {
		ms = 1
	}
	return ms
}
