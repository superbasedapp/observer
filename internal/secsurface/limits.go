package secsurface

import (
	"strconv"
	"sync"
)

// UserAgent is the fixed user agent every request carries: it names the
// product and where the check is explained, so the host's owner can tell
// what the traffic is.
const UserAgent = "SuperBased-Observer-Domains/1 (+https://superbased.app/docs/guides/domains; checks only hosts their owner proved)"

// BetaNote is the one sentence that marks the Domains check as beta wherever
// it is offered (the dashboard card, the CLI help): what it was really tested
// against. Beta changes the label, never the rules (proof of ownership, the
// limits, consent, not checked never shown as clean).
const BetaNote = "Beta: tested against local web servers, not yet against a public domain."

// DefaultPorts are the web ports a host is checked on.
var DefaultPorts = []int{80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9000, 9443}

// Limits are the per-run limits, configurable under [security.surface].
type Limits struct {
	// RatePerSecond is the most requests a second to one host (default 2).
	RatePerSecond float64 `json:"rate_per_second"`
	// PerHost is the most requests to one host in one run (default 500).
	PerHost int `json:"per_host"`
}

// The defaults and the bounds a configured value is held within.
const (
	DefaultRate    = 2.0
	DefaultPerHost = 500
	maxRate        = 50.0
	maxPerHost     = 100000
)

// Normalize fills the defaults and holds the values within bounds.
func (l Limits) Normalize() Limits {
	if l.RatePerSecond <= 0 {
		l.RatePerSecond = DefaultRate
	}
	if l.RatePerSecond > maxRate {
		l.RatePerSecond = maxRate
	}
	if l.PerHost <= 0 {
		l.PerHost = DefaultPerHost
	}
	if l.PerHost > maxPerHost {
		l.PerHost = maxPerHost
	}
	return l
}

// String is the limits in plain words.
func (l Limits) String() string {
	return strconv.FormatFloat(l.RatePerSecond, 'f', -1, 64) + " requests a second and " + strconv.Itoa(l.PerHost) + " per host"
}

// Budget counts the requests one host received in one run and refuses past
// its cap. The net layer takes from it before every connection and request
// (and paces them at the rate); it is safe for concurrent use.
type Budget struct {
	mu   sync.Mutex
	cap  int
	rate float64
	used int
	hit  bool
}

// NewBudget is a budget of capacity requests paced at rate a second.
func NewBudget(capacity int, rate float64) *Budget {
	if rate <= 0 {
		rate = DefaultRate
	}
	return &Budget{cap: capacity, rate: rate}
}

// Rate is the requests a second the net layer paces at.
func (b *Budget) Rate() float64 { return b.rate }

// Take counts one request, or reports false (and marks the limit hit) when
// the cap is reached.
func (b *Budget) Take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used >= b.cap {
		b.hit = true
		return false
	}
	b.used++
	return true
}

// Used is how many requests were counted.
func (b *Budget) Used() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// Hit reports whether the cap refused a request.
func (b *Budget) Hit() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hit
}
