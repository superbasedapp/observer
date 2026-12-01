// Package cloudcapture renders what an org admin pastes into a delivery so
// every member's cloud sessions ship to the org server with the org's cloud
// capture token (lane CCP-B, plan of record
// docs/plans/cloud-agents/claude-code-cloud-plugin-plan-2026-11-29.md
// section 5.1; operator rulings CCP-Q2 and CCP-Q4; ledger CCPLUG-2 and
// CCPLUG-5).
//
// The renderer is a table of DELIVERIES (deliveries.go), one row per way a
// cloud capture token reaches a machine. One row ships today:
// shiptoken.DeliveryClaudePlugin, the Claude server-managed settings JSON
// that force-enables the superbased Claude Code plugin (marketplace,
// enabledPlugins, and env with the SBO_CLOUD_SESSION_* names the plugin's
// flush reads), with the opt-in OTel loopback variables (CCP-Q4, off by
// default). A later delivery (env vars plus an install line for a CI step or
// another cloud agent's setup script) is one more row and one more render
// function.
//
// The token itself is delivery-neutral: nothing here changes what the
// ingest route accepts. The web2 card (GET/POST /api/org/cloud-sessions/
// capture...) and `observer-org cloud-session settings --delivery
// claude-plugin` call the same Render, so both print the same text.
//
// Pure: no database/sql, net/http, os or fsnotify (imports_test.go). The
// only inputs are plain values.
package cloudcapture
