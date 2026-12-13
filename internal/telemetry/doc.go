// Package telemetry is the telemetry rail W2 CLIENT collector
// (telemetry-rail plan §D2, canonical plan in observer_reporter
// docs/plans/telemetry-rail-plan-2026-09-13.md). It derives consent-tiered,
// content-free contract events from the node's OWN local DB — the pull
// model: the observer's durable capture tables are the staging source of
// truth, so the collector adds no write path on the capture side and a
// crash loses nothing that capture did not already lose.
//
// Consent (telemetry plan Step 5.7, 2026-10-18): the content-free
// `baseline` tier is on by default (config.Default: tier baseline, loop
// enabled); the zero-value TelemetryConfig is still off. At tier `off`, or
// with the loop disabled, the collector emits, stages and sends nothing.
// Rungs above baseline need an explicit `observer telemetry consent`. The
// OBSERVER_TELEMETRY env kill switch hard-stops everything
// (config.TelemetryKillSwitchActive).
// The server's consent floor (GET /v1/consent/config) can only DOWNGRADE
// what a node sends, never upgrade — enforced here, not by trust.
//
// Purity (TEL-S9): this package holds no SQL and no HTTP client. Every read
// and write of the node database goes through the Store seam (seam.go),
// implemented by internal/store.TelemetryStore and injected at
// NewCollector; the self-hosted reporter transport lives in
// internal/telemetry/reporterhttp. imports_test.go pins both.
//
// Privacy shape: every field in a derived event is a closed-vocabulary
// string, a count, or a duration — there is no free-text field in the base
// tier by construction. Deep-tier events are only derived from data the
// local DB already holds, stay length-capped, and are purged first on any
// tier downgrade.
package telemetry
