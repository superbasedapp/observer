package respcache

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// PolicyRecord is a stored policy: the policy, the scope it was found at
// ("" org default, or the service), its version and its salt, sealed.
type PolicyRecord struct {
	Policy  Policy
	Service string
	Version int64
	// SaltNonce and SaltCipher are the policy's key salt, sealed by the
	// Sealer under the secret id SaltSecretID(service).
	SaltNonce, SaltCipher string
}

// Entry is one stored answer. Body is sealed (BodyNonce, BodyCipher); the
// rest is metadata.
type Entry struct {
	Org, KeyHash, Partition string
	Namespace               Namespace
	Service, KeyID          string
	Model, PolicyHash       string
	Endpoint, Kind          string
	Streaming               bool
	StatusCode              int
	ContentType             string
	BodyNonce, BodyCipher   string
	Usage                   Usage
	CostUSD                 float64
	CreatedAt, ExpiresAt    time.Time
}

// Store is the cache's storage (gwstore's cache store, the one writer of
// gw_response_cache).
type Store interface {
	// Policy returns the policy in force for org and service: the
	// service's own row, else the org's default row (service ""). found is
	// false when neither exists (the cache is off).
	Policy(ctx context.Context, org, service string) (rec PolicyRecord, found bool, err error)
	// Lookup returns org's entry with keyHash if it has not expired at now.
	Lookup(ctx context.Context, org, keyHash string, now time.Time) (Entry, bool, error)
	// Put stores e, replacing an entry with the same key hash.
	Put(ctx context.Context, e Entry) error
	// WritesSince counts the entries keyID stored since since (the write
	// rate).
	WritesSince(ctx context.Context, org, keyID string, since time.Time) (int, error)
	// DeleteExpired deletes at most limit of org's entries expired at now.
	DeleteExpired(ctx context.Context, org string, now time.Time, limit int) (int, error)
}

// Sealer seals a body per org (secretref.Keystore's shape: the org's own key
// on a pooled server, the server's sealing key on a single-org one).
type Sealer interface {
	Seal(orgID, secretID string, plaintext []byte) (nonceB64, cipherB64 string, err error)
	Open(orgID, secretID, nonceB64, cipherB64 string) ([]byte, error)
}

// Embedder is contract E-1: an embeddings call over one of the org's own
// upstreams, for the request of virtual key keyID: the embedder runs the
// gateway's attempt policies (placement, the workspace fence) for that key,
// so the prompt never reaches an upstream the key's own call is refused on
// (W23R-13).
type Embedder func(ctx context.Context, org, keyID, model, text string) ([]float32, error)

// Pricer prices usage on the org's rate card; priced is false for a model
// the card does not price (such an answer is not stored: a hit must book a
// cost, never a free unbounded answer).
type Pricer func(ctx context.Context, org, model string, u Usage) (usd float64, priced bool, err error)

// UsageSourceCache is the usage source a hit is audited and booked with
// (gw_audit.usage_source = 'cache', migration 416 / PostgreSQL 0602).
const UsageSourceCache = "cache"

// SaltSecretID is the secret id a policy's salt is sealed under.
func SaltSecretID(service string) string { return "respcache-salt:" + service }

// BodySecretID is the secret id an entry's body is sealed under.
func BodySecretID(keyHash string) string { return "respcache-body:" + keyHash }

// Config builds a Service.
type Config struct {
	Store  Store
	Sealer Sealer
	Price  Pricer
	// Embed is the semantic tier's embedder; nil disables the semantic
	// tier whatever the policy says.
	Embed Embedder
	// Index is the semantic tier's in-process index; nil builds one.
	Index *Index
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// PolicyTTL is how long a policy read is reused (default 10s).
	PolicyTTL time.Duration
	// Warn receives errors that turned a lookup or a store into a miss.
	Warn func(msg string, err error)
}

// Service runs the cache's lookup and store. Safe for concurrent use.
type Service struct {
	cfg   Config
	index *Index
	vecs  *embedMemo
	mu    sync.Mutex
	pol   map[policyKey]policyCached
}

type policyKey struct{ org, service string }

type policyCached struct {
	rec   PolicyRecord
	found bool
	salt  []byte
	at    time.Time
}

// maxPolicyCache bounds the policy cache; past it the cache is cleared.
const maxPolicyCache = 4096

// expiredSweep is how many expired entries one store also deletes.
const expiredSweep = 50

// NewService builds a Service. Store and Sealer are required.
func NewService(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Sealer == nil {
		return nil, errors.New("respcache.NewService: a store and a sealer are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.PolicyTTL <= 0 {
		cfg.PolicyTTL = 10 * time.Second
	}
	idx := cfg.Index
	if idx == nil {
		idx = NewIndex(0)
	}
	return &Service{cfg: cfg, index: idx, vecs: newEmbedMemo(), pol: map[policyKey]policyCached{}}, nil
}

// Index is the service's semantic index (the admin purge drops from it).
func (s *Service) Index() *Index { return s.index }

// Forget is what an admin write tells this process's cache: org's cached
// policies are dropped (ForgetPolicy), and when vectors is true (the write
// purged stored answers) so are the semantic vectors in scope ("" service
// and key id: every one of org's) and org's remembered embeddings.
func (s *Service) Forget(org, service, keyID string, vectors bool) {
	s.ForgetPolicy(org)
	if vectors {
		s.index.Purge(org, service, keyID)
		s.vecs.forgetOrg(org)
	}
}

func (s *Service) warn(msg string, err error) {
	if s.cfg.Warn != nil && err != nil {
		s.cfg.Warn(msg, err)
	}
}

// policy returns the policy in force for org and service, its opened salt,
// and whether the cache is on.
func (s *Service) policy(ctx context.Context, org, service string) (policyCached, bool, error) {
	k := policyKey{org, service}
	now := s.cfg.Now()
	s.mu.Lock()
	c, ok := s.pol[k]
	s.mu.Unlock()
	if !ok || now.Sub(c.at) >= s.cfg.PolicyTTL || now.Before(c.at) {
		rec, found, err := s.cfg.Store.Policy(ctx, org, service)
		if err != nil {
			return policyCached{}, false, err
		}
		c = policyCached{rec: rec, found: found, at: now}
		if found && rec.Policy.Enabled() {
			salt, err := s.cfg.Sealer.Open(org, SaltSecretID(rec.Service), rec.SaltNonce, rec.SaltCipher)
			if err != nil {
				return policyCached{}, false, fmt.Errorf("respcache: open the policy salt: %w", err)
			}
			if len(salt) < 16 {
				return policyCached{}, false, errors.New("respcache: the policy salt is too short")
			}
			c.salt = salt
		}
		s.mu.Lock()
		if len(s.pol) >= maxPolicyCache {
			s.pol = map[policyKey]policyCached{}
		}
		s.pol[k] = c
		s.mu.Unlock()
	}
	on := c.found && c.rec.Policy.Normalize().Validate() == nil && c.rec.Policy.Enabled() && len(c.salt) > 0
	return c, on, nil
}

// ForgetPolicy drops org's cached policies, so the next request reads the
// store (the admin routes call it after a write in this process).
func (s *Service) ForgetPolicy(org string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.pol {
		if k.org == org {
			delete(s.pol, k)
		}
	}
}

// Hit is a stored answer served for a request.
type Hit struct {
	StatusCode  int
	ContentType string
	Body        []byte
	Usage       Usage
	CostUSD     float64
	KeyHash     string
	Semantic    bool
	Similarity  float64
}

// partitionHash is the semantic partition's stored form.
func partitionHash(salt, partition []byte) string {
	m := hmac.New(sha256.New, salt)
	m.Write([]byte("partition\x00"))
	m.Write(partition)
	return hex.EncodeToString(m.Sum(nil))
}

// Lookup returns a stored answer for r, if the policy is on and one is
// stored. Any error is a miss (returned for the caller to log); the cache
// never refuses a request the upstream could serve.
func (s *Service) Lookup(ctx context.Context, r Request) (Hit, bool, error) {
	pc, on, err := s.policy(ctx, r.Org, r.Service)
	if err != nil || !on {
		return Hit{}, false, err
	}
	p := pc.rec.Policy.Normalize()
	d := Derive(p, r)
	if !d.Cacheable {
		return Hit{}, false, nil
	}
	now := s.cfg.Now()
	keyHash := KeyHash(pc.salt, d.Material)
	e, found, err := s.cfg.Store.Lookup(ctx, r.Org, keyHash, now)
	if err != nil {
		return Hit{}, false, err
	}
	part := partitionHash(pc.salt, d.Partition)
	if found && entryServes(serveCheck{e: e, r: r, d: d, part: part, now: now, ttl: p.TTL}) {
		return s.open(e, false, 1)
	}
	if !p.Semantic() || s.cfg.Embed == nil || d.SemanticText == "" {
		return Hit{}, false, nil
	}
	// A partition with no candidate for this model and policy can only
	// miss: no embeddings call is made for it (W2M-60 D5).
	if !s.index.Has(part, r.Model, r.PolicyHash, now) {
		return Hit{}, false, nil
	}
	vec, err := s.embedding(ctx, r.Org, r.KeyID, p.EmbedModel, d.SemanticText, now)
	if err != nil || len(vec) == 0 {
		return Hit{}, false, err
	}
	m, ok := s.index.Search(part, r.Model, r.PolicyHash, vec, p.SimilarityFloor, now)
	if !ok {
		return Hit{}, false, nil
	}
	e, found, err = s.cfg.Store.Lookup(ctx, r.Org, m.KeyHash, now)
	if err != nil || !found || !entryServes(serveCheck{e: e, r: r, d: d, part: part, now: now, ttl: p.TTL}) {
		return Hit{}, false, err
	}
	return s.open(e, true, m.Similarity)
}

// embedding returns text's embedding under model for org: the one a recent
// call already paid for (a lookup's, reused by the same request's store),
// else a new embeddings call for key keyID, remembered for a while. A
// remembered vector is shared across the org's keys: reusing it sends
// nothing anywhere, so it needs no attempt policy of its own.
func (s *Service) embedding(ctx context.Context, org, keyID, model, text string, now time.Time) ([]float32, error) {
	k := newMemoKey(org, model, text)
	if v, ok := s.vecs.get(k, now); ok {
		return v, nil
	}
	v, err := s.cfg.Embed(ctx, org, keyID, model, text)
	if err != nil || len(v) == 0 {
		return nil, err
	}
	s.vecs.put(k, v, now)
	return v, nil
}

// serveCheck is what one serve rule judges: the stored entry, the request
// and its derived key, the request's partition, the clock and the TTL of the
// policy in force now.
type serveCheck struct {
	e    Entry
	r    Request
	d    Derived
	part string
	now  time.Time
	ttl  time.Duration
}

// serveRule is one row of the serve table: an entry found by its key is
// still checked against the request before it is served.
type serveRule struct {
	name string
	ok   func(c serveCheck) bool
}

// serveRules are walked on every hit, exact or semantic: the stored entry
// must be unexpired, younger than the TTL of the policy in force NOW (a
// shortened TTL applies to answers already stored, W2M-60 D4), in the same
// partition (org, scope, end user, model, policy hash, endpoint, stream
// shape, parameters, forwarded headers), for the same model and policy hash,
// and in the requester's own namespace.
var serveRules = []serveRule{
	{"unexpired", func(c serveCheck) bool { return c.now.Before(c.e.ExpiresAt) }},
	{"within_policy_ttl", func(c serveCheck) bool { return c.now.Before(c.e.CreatedAt.Add(c.ttl)) }},
	{"same_org", func(c serveCheck) bool { return c.e.Org == c.r.Org }},
	{"same_partition", func(c serveCheck) bool { return c.e.Partition == c.part }},
	{"same_model", func(c serveCheck) bool { return c.e.Model == c.r.Model }},
	{"same_policy", func(c serveCheck) bool { return c.e.PolicyHash == c.r.PolicyHash }},
	{"same_stream", func(c serveCheck) bool { return c.e.Streaming == c.r.Streaming }},
	{"own_namespace", func(c serveCheck) bool {
		if c.d.Shared {
			return c.e.Namespace == NamespaceService && c.e.Service == c.r.Service
		}
		return c.e.Namespace == NamespaceKey && c.e.KeyID == c.r.KeyID
	}},
}

func entryServes(c serveCheck) bool {
	for _, row := range serveRules {
		if !row.ok(c) {
			return false
		}
	}
	return true
}

func (s *Service) open(e Entry, semantic bool, sim float64) (Hit, bool, error) {
	body, err := s.cfg.Sealer.Open(e.Org, BodySecretID(e.KeyHash), e.BodyNonce, e.BodyCipher)
	if err != nil {
		return Hit{}, false, fmt.Errorf("respcache: open a stored body: %w", err)
	}
	return Hit{
		StatusCode: e.StatusCode, ContentType: e.ContentType, Body: body, Usage: e.Usage,
		CostUSD: e.CostUSD, KeyHash: e.KeyHash, Semantic: semantic, Similarity: sim,
	}, true, nil
}

// Store outcomes (StoreResult.Reason) beyond StoreDecision's.
const (
	SkipOff         = "off"
	SkipUncacheable = "uncacheable"
	SkipModel       = "model_unknown"
	SkipUnpriced    = "unpriced"
	SkipWriteRate   = "write_rate"
)

// StoreResult says whether an answer was stored, and if not, why.
type StoreResult struct {
	Stored  bool
	Reason  string
	KeyHash string
}

// Store offers a forwarded answer to the cache. It never blocks the client:
// the caller runs it off the client path (S-9 After).
func (s *Service) Store(ctx context.Context, r Request, o Outcome) (StoreResult, error) {
	pc, on, err := s.policy(ctx, r.Org, r.Service)
	if err != nil {
		return StoreResult{Reason: SkipOff}, err
	}
	if !on {
		return StoreResult{Reason: SkipOff}, nil
	}
	p := pc.rec.Policy.Normalize()
	if ok, why := StoreDecision(o, r.Streaming); !ok {
		return StoreResult{Reason: why}, nil
	}
	model, rule := StoredModel(r.Model, AnsweredModel(o.Body, o.Streaming))
	if rule == ModelUnknown {
		return StoreResult{Reason: SkipModel}, nil
	}
	kr := r
	kr.Model = model
	d := Derive(p, kr)
	if !d.Cacheable {
		return StoreResult{Reason: SkipUncacheable}, nil
	}
	now := s.cfg.Now()
	if s.cfg.Price == nil {
		return StoreResult{Reason: SkipUnpriced}, nil
	}
	cost, priced, err := s.cfg.Price(ctx, r.Org, model, o.Usage)
	if err != nil || !priced {
		return StoreResult{Reason: SkipUnpriced}, err
	}
	n, err := s.cfg.Store.WritesSince(ctx, r.Org, r.KeyID, now.Add(-time.Minute))
	if err != nil {
		return StoreResult{Reason: SkipWriteRate}, err
	}
	if n >= p.WriteRatePerMinute {
		return StoreResult{Reason: SkipWriteRate}, nil
	}
	keyHash := KeyHash(pc.salt, d.Material)
	nonce, ciphertext, err := s.cfg.Sealer.Seal(r.Org, BodySecretID(keyHash), o.Body)
	if err != nil {
		return StoreResult{}, fmt.Errorf("respcache: seal: %w", err)
	}
	ns := NamespaceKey
	if d.Shared {
		ns = NamespaceService
	}
	part := partitionHash(pc.salt, d.Partition)
	e := Entry{
		Org: r.Org, KeyHash: keyHash, Partition: part, Namespace: ns, Service: r.Service, KeyID: r.KeyID,
		Model: model, PolicyHash: r.PolicyHash, Endpoint: r.Endpoint, Kind: r.Kind, Streaming: r.Streaming,
		StatusCode: o.StatusCode, ContentType: o.ContentType, BodyNonce: nonce, BodyCipher: ciphertext,
		Usage: o.Usage, CostUSD: cost, CreatedAt: now, ExpiresAt: now.Add(p.TTL),
	}
	if err := s.cfg.Store.Put(ctx, e); err != nil {
		return StoreResult{}, err
	}
	if _, err := s.cfg.Store.DeleteExpired(ctx, r.Org, now, expiredSweep); err != nil {
		s.warn("respcache: delete expired entries", err)
	}
	if p.Semantic() && s.cfg.Embed != nil && d.SemanticText != "" {
		// The lookup of this request may have paid for the embedding
		// already; it is reused, never asked for twice (W2M-60 D5).
		vec, err := s.embedding(ctx, r.Org, r.KeyID, p.EmbedModel, d.SemanticText, now)
		if err != nil {
			s.warn("respcache: embed a stored request", err)
		} else if len(vec) > 0 {
			s.index.Add(IndexEntry{
				Org: r.Org, Service: r.Service, KeyID: r.KeyID, Partition: part, Expires: e.ExpiresAt,
				Candidate: Candidate{KeyHash: keyHash, Model: model, PolicyHash: r.PolicyHash, Vector: vec},
			})
		}
	}
	return StoreResult{Stored: true, KeyHash: keyHash}, nil
}
