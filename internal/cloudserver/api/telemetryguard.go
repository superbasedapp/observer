package api

import (
	"container/list"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// telemetryguard.go is the telemetry lane's failed sign-in guard (ported
// from observer_reporter's T26b authguard, 2026-12-09; reworked in v1.49.2
// review round 2, S3): a per-source limit on failed sign-ins with a secret a
// browser or a machine was handed, a view token (/v1/me/telemetry/*), a link
// code on the web page (/v1/link/view), or a link code a machine joins with
// (POST /v1/telemetry/link/join). The shared per-IP window (rateLimitIP)
// caps how often a source may call; it never sees a guesser who spreads
// wrong secrets across windows. This guard does.
//
// A browser's source is an IPv4 address or an IPv6 /64 (guardSourceKey),
// taken from the request identity the trusted-edge fence selected
// (edgeClientIP: CF-Connecting-IP only when the request came through the
// trusted edge, the TCP peer otherwise). A join's source is the joining
// install ("install:<id>"), which proved its own device key first. A request
// whose source cannot be read is refused (fail closed), never let through
// uncounted.
//
// Each failure adds one to the source's count; the count decays by one every
// telemetryGuardDecay. Once the count passes telemetryGuardFreeFailures,
// each failure locks the source out for telemetryGuardBase << (count - free
// - 1), at most telemetryGuardMax. While locked, every guarded request from
// the source gets 429 with Retry-After before its credential is looked at,
// so a lockout cannot be probed. A success ends nothing but the source's
// lockout: it never lowers the count, so valid requests interleaved with
// guesses do not reset it.
//
// The table is bounded. Sources are kept in least-recently-failed order, and
// each failure drops at most telemetryGuardPruneStep sources from the old end
// whose count has decayed to zero and whose lockout is over; a source with a
// count or a lockout is never dropped. When the table holds
// telemetryGuardMaxSources sources that all still count, a new source shares
// one overflow count with every other source that found no room: under such
// a flood those sources are limited together (fail closed), while every
// source already in the table keeps its own count.
//
// State is in memory, one per serve process: a restart forgets it, which
// only loosens it briefly. The cloud serves the lane from one API process;
// behind several replicas each keeps its own count, which multiplies the
// free failures by the replica count and nothing else (ledger
// V1492-TELEMLANE-2). Logs name the source, method and path, never the
// credential.

const (
	// telemetryGuardFreeFailures is how many failures a source's count may
	// hold before the first lockout.
	telemetryGuardFreeFailures = 10
	// telemetryGuardDecay is how long the count takes to lose one failure.
	telemetryGuardDecay = 6 * time.Minute
	// telemetryGuardBase is the first lockout; each further failure doubles it.
	telemetryGuardBase = 2 * time.Second
	// telemetryGuardMax caps one lockout.
	telemetryGuardMax = 15 * time.Minute
	// telemetryGuardMaxSources bounds the table; telemetryGuardPruneStep is
	// how many expired sources one failure may drop.
	telemetryGuardMaxSources = 100000
	telemetryGuardPruneStep  = 8
	// telemetryGuardOverflow is the shared source of the sources that found
	// no room in a full table.
	telemetryGuardOverflow = "overflow"
)

type guardState struct {
	key    string
	count  float64   // failures, decayed to at
	at     time.Time // when count was last brought up to date
	last   time.Time // latest failure
	until  time.Time // locked out until
	logged time.Time // latest refusal logged (one line per lockout)
	elem   *list.Element
}

// decay brings st's count up to now.
func (st *guardState) decay(now time.Time) {
	if now.After(st.at) {
		st.count -= float64(now.Sub(st.at)) / float64(telemetryGuardDecay)
		if st.count < 0 {
			st.count = 0
		}
		st.at = now
	}
}

// expired reports whether st holds nothing: no count and no lockout.
func (st *guardState) expired(now time.Time) bool {
	st.decay(now)
	return st.count == 0 && !now.Before(st.until)
}

// telemetryGuard is the in-memory failure table.
type telemetryGuard struct {
	mu    sync.Mutex
	m     map[string]*guardState
	order *list.List // of *guardState, least recently failed first
	max   int
	now   func() time.Time
}

func newTelemetryGuard(now func() time.Time) *telemetryGuard {
	return &telemetryGuard{m: map[string]*guardState{}, order: list.New(), max: telemetryGuardMaxSources, now: now}
}

// guardSourceKey groups an address: IPv4 as itself, IPv6 by its /64 (one
// customer network usually holds a whole /64).
func guardSourceKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	p, err := a.Prefix(64)
	if err != nil {
		return a.String()
	}
	return p.String()
}

// lookup returns the state that counts for key: its own, or, when the table
// is full and key has none, the shared overflow state (nil when neither
// exists). Called under mu.
func (g *telemetryGuard) lookup(key string) *guardState {
	if st := g.m[key]; st != nil {
		return st
	}
	if len(g.m) >= g.max {
		return g.m[telemetryGuardOverflow]
	}
	return nil
}

// check reports whether key may present a credential now, and the wait
// otherwise; first is true on the first refusal of a lockout (for the log).
func (g *telemetryGuard) check(key string) (ok bool, wait time.Duration, failures int, first bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	st := g.lookup(key)
	if st == nil || !now.Before(st.until) {
		return true, 0, 0, false
	}
	st.decay(now)
	first = st.logged.Before(st.last)
	if first {
		st.logged = now
	}
	return false, st.until.Sub(now), int(st.count + 0.5), first
}

// fail records one failure for key and returns the lockout it starts (0
// while the source is within its free failures) and the source's count.
func (g *telemetryGuard) fail(key string) (lock time.Duration, failures int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.prune(now)
	st := g.m[key]
	if st == nil {
		if len(g.m) >= g.max {
			key = telemetryGuardOverflow
			st = g.m[key]
		}
		if st == nil {
			st = &guardState{key: key, at: now}
			st.elem = g.order.PushBack(st)
			g.m[key] = st
		}
	}
	st.decay(now)
	st.count++
	st.last = now
	g.order.MoveToBack(st.elem)
	n := int(st.count + 0.5)
	if over := n - telemetryGuardFreeFailures; over > 0 {
		lock = telemetryGuardMax
		if over <= 30 {
			if d := telemetryGuardBase << (over - 1); d > 0 && d < lock {
				lock = d
			}
		}
		st.until = now.Add(lock)
	}
	return lock, n
}

// succeed ends key's lockout, if it has one. Its count stays and decays.
func (g *telemetryGuard) succeed(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if st := g.m[key]; st != nil {
		st.until = time.Time{}
	}
}

// prune drops at most telemetryGuardPruneStep sources from the old end of
// the order whose count has decayed to zero and whose lockout is over; it
// stops at the first source that still counts. Called under mu.
func (g *telemetryGuard) prune(now time.Time) {
	for i := 0; i < telemetryGuardPruneStep; i++ {
		e := g.order.Front()
		if e == nil {
			return
		}
		st, _ := e.Value.(*guardState)
		if st == nil || !st.expired(now) {
			return
		}
		g.order.Remove(e)
		delete(g.m, st.key)
	}
}

// size is the number of sources held (tests).
func (g *telemetryGuard) size() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.m)
}

// guardKey is the request's guard source; ok is false when the request
// identity cannot be read (the guard then refuses the request).
func guardKey(r *http.Request) (string, bool) {
	ip, err := rateLimitKey(r)
	if err != nil || ip == "" {
		return "", false
	}
	return guardSourceKey(ip), true
}

// guardInstallKey is a joining install's guard source.
func guardInstallKey(installID string) string { return "install:" + installID }

// telemetryGuardGate runs before a view token or link code from a browser is
// checked. It answers 429 (and returns false) while the source is locked
// out, and 400 when the source cannot be read.
func (s *Server) telemetryGuardGate(w http.ResponseWriter, r *http.Request) bool {
	key, ok := guardKey(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_client_ip", "could not determine the client IP")
		return false
	}
	return s.telemetryGuardGateKey(w, r, key)
}

// telemetryGuardGateKey is telemetryGuardGate for a known source key.
func (s *Server) telemetryGuardGateKey(w http.ResponseWriter, r *http.Request, key string) bool {
	if s.telemetryGuard == nil {
		return true
	}
	ok, wait, n, first := s.telemetryGuard.check(key)
	if ok {
		return true
	}
	if first {
		s.log.Warn("cloudserver/api: telemetry sign-in refused: source locked out",
			"source", key, "method", r.Method, "path", r.URL.Path, "failures", n, "retry_in", wait.Round(time.Second).String())
	}
	writeRateLimited(w, wait)
	return false
}

// telemetryGuardFailed records a wrong view token or link code from the
// request's source.
func (s *Server) telemetryGuardFailed(r *http.Request) {
	if key, ok := guardKey(r); ok {
		s.telemetryGuardFailedKey(r, key)
	}
}

// telemetryGuardFailedKey records a failure for a known source key.
func (s *Server) telemetryGuardFailedKey(r *http.Request, key string) {
	if s.telemetryGuard == nil {
		return
	}
	if lock, n := s.telemetryGuard.fail(key); lock > 0 {
		s.log.Warn("cloudserver/api: telemetry failed sign-ins; source locked out",
			"source", key, "failures", n, "method", r.Method, "path", r.URL.Path, "lock", lock.String())
	}
}

// telemetryGuardSucceeded ends the request's source's lockout (its count
// stays).
func (s *Server) telemetryGuardSucceeded(r *http.Request) {
	if key, ok := guardKey(r); ok && s.telemetryGuard != nil {
		s.telemetryGuard.succeed(key)
	}
}
