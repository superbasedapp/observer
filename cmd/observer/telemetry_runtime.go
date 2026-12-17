//go:build !sbo_omit_telemetry

package main

import (
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// telemetry_runtime.go holds what the telemetry server last answered this
// daemon (v1.49.2, node e2e F3). The server can pause usage telemetry (its
// consent ceiling reads off while its kill switch is engaged) or tell an
// install to stop (403, 410). Neither is a local fact: a status read from
// the config alone said "on" while the daemon sent nothing. The loop records
// each answer here and every status surface in the daemon (the dashboard's
// GET /api/telemetry/settings and /notice, which `observer telemetry show`
// reads) folds it into the one decision (telemetrygate.Facts.Server), so
// they show the effective state: the local consent AND the server's answer.
//
// One owner: runTelemetryLoop is the only writer; the dashboard handlers
// only read. A process that runs no loop (the CLI) holds the zero value and
// decides on the local facts alone.

// telemetryServerRecord is the server's last answers and when they came.
type telemetryServerRecord struct {
	mu      sync.Mutex
	facts   telemetrygate.ServerFacts
	checked time.Time
}

// telemetryServer is this process's record (written by the daemon's loop).
var telemetryServer = &telemetryServerRecord{}

// recordCeiling stores the server's consent ceiling (max_tier) as asked at.
func (r *telemetryServerRecord) recordCeiling(ceiling string, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.facts.Checked = true
	r.facts.Ceiling = ceiling
	r.checked = at.UTC()
}

// setStopped records whether the server's last answer told this install to
// stop.
func (r *telemetryServerRecord) setStopped(stopped bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.facts.Stopped = stopped
}

// reset forgets every answer: a loop starting afresh asks again.
func (r *telemetryServerRecord) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.facts = telemetrygate.ServerFacts{}
	r.checked = time.Time{}
}

// get returns the server facts and when the ceiling was last asked (zero
// when never).
func (r *telemetryServerRecord) get() (telemetrygate.ServerFacts, time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.facts, r.checked
}

// telemetryServerView is the server half of the telemetry status the
// dashboard serves (GET /api/telemetry/settings "server").
type telemetryServerView struct {
	// Checked: the daemon asked the server for its consent ceiling and got
	// an answer.
	Checked bool `json:"checked"`
	// CheckedAt is when (RFC 3339 UTC; "" when never).
	CheckedAt string `json:"checked_at"`
	// MaxTier is the server's last ceiling ("" when never asked).
	MaxTier string `json:"max_tier"`
	// Paused: the server's ceiling turns usage telemetry off for this
	// install now; the daemon asks again every cycle.
	Paused bool `json:"paused"`
	// Limited: the server's ceiling lowers the tier without turning it off.
	Limited bool `json:"limited"`
	// Stopped: the server refused this install (403, 410).
	Stopped bool `json:"stopped"`
}

// telemetryServerViewFor renders the server facts behind the decision dec.
func telemetryServerViewFor(f telemetrygate.ServerFacts, at time.Time, dec telemetrygate.Decision) telemetryServerView {
	v := telemetryServerView{
		Checked: f.Checked,
		MaxTier: f.Ceiling,
		Paused:  dec.Rule == telemetrygate.RulePausedByServer,
		Limited: dec.Limited,
		Stopped: f.Stopped,
	}
	if !at.IsZero() {
		v.CheckedAt = at.UTC().Format(time.RFC3339)
	}
	return v
}
