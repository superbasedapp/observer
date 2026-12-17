// Package settingsnap owns the closed allow-list of settings a machine
// reports in its per-machine settings snapshot (headless plan O2,
// docs/plans/headless-node-and-online-dashboard-parity-2026-12-14.md section
// 4.3, operator ruling L-490).
//
// The snapshot shows an admin, or the owner of a headless machine, how the
// machine's switches are set. Only two value shapes may cross the wire: a
// bool and a string from a closed enum. Both come from plain-tier keys of
// the settings inventory (internal/configschema). A path, a host, a URL,
// free text, a number or a secret can never be one of those shapes, so the
// content floor is structural, the same rule as the reportable pinnable keys
// (internal/policyfam/nodegov "Effective-value reporting").
//
// The package is pure: no config, no SQL, no HTTP (pinned by
// imports_test.go). The node reads values through an injected getter
// (cmd/observer/settings_snapshot.go); the org server validates what it
// stores against the same table (internal/orgserver/ingest).
package settingsnap
