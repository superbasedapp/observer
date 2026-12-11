package sandboxremote

import (
	"fmt"
	"time"
)

// keepalive.go is the pure keep-alive rule of a hosted row whose box is
// created with a short lifetime and extended while its run is active (a
// row whose wire client implements Extender and whose driver asks for it:
// the SandHold row, [terminal.sandbox.sandhold] timeout_seconds and
// max_lifetime_seconds). No clock, no network: the host helper's loop
// calls these with its own now.

// KeepAlive is one box's keep-alive budget.
type KeepAlive struct {
	// Step is the lifetime each extension asks for, counted from the
	// extension (the box's create timeout).
	Step time.Duration
	// MaxLife bounds the box's whole life, counted from Created.
	MaxLife time.Duration
	// Created is when the box was created.
	Created time.Time
}

// keepAliveLeadMax is the most time before a box's stop at which it is
// extended; a shorter step extends at a third of it.
const keepAliveLeadMax = 2 * time.Minute

// Lead is how long before the box's stop the next extension is sent.
func (k KeepAlive) Lead() time.Duration {
	return min(k.Step/3, keepAliveLeadMax)
}

// Limit is the latest stop time the keep-alive may give the box.
func (k KeepAlive) Limit() time.Time { return k.Created.Add(k.MaxLife) }

// Wait is how long to wait at now before extending a box that stops at
// deadline; ok=false when the box is already at its limit (no extension
// left to send).
func (k KeepAlive) Wait(now, deadline time.Time) (wait time.Duration, ok bool) {
	if k.Step <= 0 || !deadline.Before(k.Limit()) {
		return 0, false
	}
	return max(deadline.Add(-k.Lead()).Sub(now), 0), true
}

// Extend is the timeout, in whole seconds from now, an extension sent at
// now asks for: one step, cut at the limit. ok=false when nothing is left.
func (k KeepAlive) Extend(now time.Time) (seconds int, ok bool) {
	target := now.Add(k.Step)
	if lim := k.Limit(); target.After(lim) {
		target = lim
	}
	s := int(target.Sub(now) / time.Second)
	if s <= 0 {
		return 0, false
	}
	return s, true
}

// KeepAliveRefusal is the line a refused extension prints: the box then
// stops at its last granted time (never hidden, ruling 2026-12-07).
func KeepAliveRefusal(vendor, boxID string, stops time.Time, err error) string {
	return fmt.Sprintf("%s did not extend box %s (%v); it stops by itself at %s", vendor, boxID, err, stops.UTC().Format(time.RFC3339))
}
