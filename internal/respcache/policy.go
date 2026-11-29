package respcache

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// Mode is a cache policy's tier: off, exact match only, or exact match then
// the semantic tier. A closed vocabulary (gw_cache_policy.mode's CHECK).
type Mode string

const (
	// ModeOff never reads or writes the cache. The zero value means off.
	ModeOff Mode = "off"
	// ModeExact serves only a stored answer whose key matches exactly.
	ModeExact Mode = "exact"
	// ModeExactSemantic tries the exact key, then the semantic tier.
	ModeExactSemantic Mode = "exact_semantic"
)

// Namespace is who may share an entry (review F-15, poisoning): one app key,
// or every key of one service. A closed vocabulary.
type Namespace string

const (
	// NamespaceKey caches per app key. The default.
	NamespaceKey Namespace = "key"
	// NamespaceService shares entries across a service's keys, and only
	// for a verified end user; a request with none falls back to its key.
	NamespaceService Namespace = "service"
)

// Bounds of a policy. A policy outside them is refused, never clamped.
const (
	// MinTTL and MaxTTL bound an entry's life.
	MinTTL = time.Minute
	MaxTTL = 30 * 24 * time.Hour
	// DefaultTTL is a new policy's entry life.
	DefaultTTL = time.Hour
	// MinSimilarityFloor is the lowest similarity floor a policy may set:
	// below it the semantic tier would serve answers to questions that are
	// only roughly alike.
	MinSimilarityFloor = 0.90
	// DefaultSimilarityFloor is a new policy's floor.
	DefaultSimilarityFloor = 0.97
	// MaxWriteRatePerMinute bounds the per-key write rate.
	MaxWriteRatePerMinute = 10000
	// DefaultWriteRatePerMinute is a new policy's per-key write rate.
	DefaultWriteRatePerMinute = 60
	// MaxEmbedModelLen bounds the embeddings model id.
	MaxEmbedModelLen = 200
)

// Policy is one org's (or one service's) cache policy (gw_cache_policy).
type Policy struct {
	// Mode is the tier; "" reads as off.
	Mode Mode `json:"mode"`
	// TTL is how long an entry is served after it was stored.
	TTL time.Duration `json:"-"`
	// Namespace is who shares an entry; "" reads as key.
	Namespace Namespace `json:"namespace"`
	// WriteRatePerMinute is the most entries one app key may store per
	// minute (poisoning control).
	WriteRatePerMinute int `json:"write_rate_per_minute"`
	// SimilarityFloor is the semantic tier's minimum cosine similarity.
	SimilarityFloor float64 `json:"similarity_floor"`
	// AllowSampling lets a request with a non-zero (or the provider's
	// default) temperature be cached. Off by default: a sampled answer is
	// not the answer to the request, only one of them.
	AllowSampling bool `json:"allow_sampling"`
	// EmbedModel is the embeddings model the semantic tier asks the org's
	// own upstream for. Required for exact_semantic.
	EmbedModel string `json:"embed_model"`
}

// DefaultPolicy is the policy of an org that never wrote one: off.
func DefaultPolicy() Policy {
	return Policy{
		Mode: ModeOff, TTL: DefaultTTL, Namespace: NamespaceKey,
		WriteRatePerMinute: DefaultWriteRatePerMinute, SimilarityFloor: DefaultSimilarityFloor,
	}
}

// Normalize fills the zero fields with their defaults: "" mode is off and
// "" namespace is key.
func (p Policy) Normalize() Policy {
	if p.Mode == "" {
		p.Mode = ModeOff
	}
	if p.Namespace == "" {
		p.Namespace = NamespaceKey
	}
	p.EmbedModel = strings.TrimSpace(p.EmbedModel)
	return p
}

// Enabled reports whether the policy reads or writes the cache.
func (p Policy) Enabled() bool {
	m := p.Normalize().Mode
	return m == ModeExact || m == ModeExactSemantic
}

// Semantic reports whether the semantic tier runs.
func (p Policy) Semantic() bool { return p.Normalize().Mode == ModeExactSemantic }

// policyRule is one row of the validation table: a refusal when bad holds.
type policyRule struct {
	name string
	bad  func(Policy) bool
	msg  func(Policy) string
}

// policyRules is the ordered validation table (one test per row). An off
// policy is still validated, so an admin cannot store a policy that would be
// refused the moment it is turned on.
var policyRules = []policyRule{
	{"mode", func(p Policy) bool {
		return p.Mode != ModeOff && p.Mode != ModeExact && p.Mode != ModeExactSemantic
	}, func(p Policy) string { return fmt.Sprintf("mode %q is not one of off, exact, exact_semantic", p.Mode) }},
	{"namespace", func(p Policy) bool {
		return p.Namespace != NamespaceKey && p.Namespace != NamespaceService
	}, func(p Policy) string { return fmt.Sprintf("namespace %q is not one of key, service", p.Namespace) }},
	{
		"ttl", func(p Policy) bool { return p.TTL < MinTTL || p.TTL > MaxTTL },
		func(p Policy) string { return fmt.Sprintf("ttl %s is outside %s to %s", p.TTL, MinTTL, MaxTTL) },
	},
	{"write_rate", func(p Policy) bool {
		return p.WriteRatePerMinute < 1 || p.WriteRatePerMinute > MaxWriteRatePerMinute
	}, func(p Policy) string {
		return fmt.Sprintf("write_rate_per_minute %d is outside 1 to %d", p.WriteRatePerMinute, MaxWriteRatePerMinute)
	}},
	{"similarity_floor", func(p Policy) bool {
		return math.IsNaN(p.SimilarityFloor) || p.SimilarityFloor < MinSimilarityFloor || p.SimilarityFloor > 1
	}, func(p Policy) string {
		return fmt.Sprintf("similarity_floor %v is outside %v to 1 (a lower floor serves answers to questions that are only roughly alike)", p.SimilarityFloor, MinSimilarityFloor)
	}},
	{
		"embed_model_required", func(p Policy) bool { return p.Mode == ModeExactSemantic && p.EmbedModel == "" },
		func(Policy) string {
			return "exact_semantic needs an embed_model served by one of the org's own upstreams"
		},
	},
	{"embed_model_shape", func(p Policy) bool {
		return len(p.EmbedModel) > MaxEmbedModelLen || strings.ContainsAny(p.EmbedModel, "\x00\r\n")
	}, func(Policy) string {
		return fmt.Sprintf("embed_model is at most %d bytes with no control characters", MaxEmbedModelLen)
	}},
}

// ValidationError is a policy refusal: the rule that failed and why.
type ValidationError struct {
	Rule, Msg string
}

func (e *ValidationError) Error() string { return "respcache: " + e.Msg }

// Validate refuses a policy outside the bounds, walking policyRules top
// down. It validates the normalized policy.
func (p Policy) Validate() error {
	n := p.Normalize()
	for _, r := range policyRules {
		if r.bad(n) {
			return &ValidationError{Rule: r.name, Msg: r.msg(n)}
		}
	}
	return nil
}
