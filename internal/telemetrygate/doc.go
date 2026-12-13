// Package telemetrygate is the one place that decides whether usage
// telemetry may run on this machine: collect, stage and send.
//
// The decision is an ordered rule table walked top-down (Decide). It reads
// local facts only, which the caller gathers (cmd/observer/telemetry_gate.go):
// the OBSERVER_TELEMETRY kill switch, the [telemetry] loop switch and tier,
// the consent the person recorded (`observer telemetry consent <tier>` or the
// dashboard switch), whether this machine holds a SuperBased Cloud sign-in,
// and whether the one-time notice was shown to the person and recorded.
//
// The release ruling (v1.49.1) the table encodes:
//
//   - Usage telemetry is on by default at the content-free baseline tier for
//     a machine that is not signed in to SuperBased Cloud.
//   - On a machine signed in to SuperBased Cloud it is never on by default:
//     it sends only after the person recorded a consent, as Cloud
//     Intelligence does.
//   - A sign-in that could not be read counts as one: an error never turns
//     the default on.
//   - No batch leaves before the notice was shown to the person and recorded
//     (a recorded consent counts: the person read the disclosure to give it).
//
// After the local rows come the telemetry server's last answers, which only
// the running daemon knows (Facts.Server): a stop answer (403, 410) and a
// consent ceiling of off (the server paused ingest). They never turn
// telemetry on or raise its tier; they say why a machine whose own settings
// allow telemetry is not sending now, so every status surface shows the
// effective state (v1.49.2, node e2e F3).
//
// The package is pure: no database, network, file or environment access
// (pinned by imports_test.go). Higher tiers (enrichment, deep) always need a
// recorded consent in any case; the consent command enforces that, and the
// table treats any tier without a matching receipt as the default.
package telemetrygate
