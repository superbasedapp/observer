package detectors

import (
	"errors"
	"math"
)

// semantic.go is the semantic check's math (gap row N6): cosine similarity
// of a request's embedding against the organization's own example
// embeddings, over a bounded in-process set. The vector store decision
// (pgvector or in-process) is the operator's (D-27); this is the bounded
// in-process form.

// Semantic-check bounds.
const (
	// MaxExamplesPerCheck bounds one check's example set.
	MaxExamplesPerCheck = 256
	// MaxExampleBytes bounds one example's text.
	MaxExampleBytes = 8 << 10
	// MaxVectorDims bounds an embedding's length.
	MaxVectorDims = 8192
	// DefaultSemanticThreshold is the similarity a match needs when the
	// check sets none.
	DefaultSemanticThreshold = 0.85
	// CategorySemanticPrefix prefixes a semantic finding's category; the
	// rest is the matched example's id.
	CategorySemanticPrefix = "semantic:"
)

// ErrVector refuses an embedding that cannot be compared.
var ErrVector = errors.New("detectors: unusable embedding")

// Example is one organization-written example, embedded.
type Example struct {
	ID     string
	Vector []float32
}

// ValidVector reports whether v is a usable embedding: non-empty, at most
// MaxVectorDims long, every value finite, not all zero.
func ValidVector(v []float32) bool {
	if len(v) == 0 || len(v) > MaxVectorDims {
		return false
	}
	nonZero := false
	for _, x := range v {
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return false
		}
		if x != 0 {
			nonZero = true
		}
	}
	return nonZero
}

// Cosine returns the cosine similarity of a and b, in [-1, 1]. ok is false
// when either vector is unusable or their lengths differ (embeddings from
// two models are never compared).
func Cosine(a, b []float32) (float64, bool) {
	if len(a) != len(b) || !ValidVector(a) || !ValidVector(b) {
		return 0, false
	}
	var dot, na, nb float64
	for i := range a {
		x, y := float64(a[i]), float64(b[i])
		dot += x * y
		na += x * x
		nb += y * y
	}
	s := dot / (math.Sqrt(na) * math.Sqrt(nb))
	if s > 1 {
		s = 1
	} else if s < -1 {
		s = -1
	}
	return s, true
}

// BestMatch returns the example most similar to v (the first on a tie), its
// similarity, and whether any example could be compared. The caller compares
// the score with the check's threshold. At most MaxExamplesPerCheck examples
// are read; more is an error (the store bounds the set, so this is a
// defect, not a load).
func BestMatch(v []float32, examples []Example) (id string, score float64, ok bool, err error) {
	if !ValidVector(v) {
		return "", 0, false, ErrVector
	}
	if len(examples) > MaxExamplesPerCheck {
		return "", 0, false, errors.New("detectors: too many examples for one semantic check")
	}
	best := math.Inf(-1)
	for _, e := range examples {
		s, comparable := Cosine(v, e.Vector)
		if !comparable {
			continue
		}
		if s > best {
			best, id, ok = s, e.ID, true
		}
	}
	if !ok {
		return "", 0, false, nil
	}
	return id, best, true, nil
}

// SemanticVerdict turns a best match into a Verdict for segment seg: one
// finding, scored by its similarity, when an example was comparable. A
// negative similarity is scored 0: a Finding's negative Score means "the
// detector gave none", which the verdict rule counts as a hit (hitRules
// "unscored"), so an anti-similar text must never carry one (review
// W2-EXTDET D2).
func SemanticVerdict(seg int, id string, score float64, ok bool) Verdict {
	if !ok {
		return Verdict{}
	}
	if score < 0 || math.IsNaN(score) {
		score = 0
	}
	return Verdict{Findings: []Finding{{Segment: seg, Category: CategorySemanticPrefix + id, Score: score}}}
}
