package policy

import "testing"

// TestCloudAccountRows pins PLN-1 (v1.49.2 lane GUARD; the planner fork's
// L2 rows, Rahul Raj): deleting the person's Observer Cloud account is
// denied to an agent (R-165, observe flags), through the CLI and through the
// dashboard route, whose handler always passes --yes; signing out, and the
// local-only clear, ask in both modes. A body clears only this machine's
// sign-in when its local_only is plainly true; any other body deletes the
// account, so it is denied.
func TestCloudAccountRows(t *testing.T) {
	t.Parallel()
	const url = `http://127.0.0.1:8820/api/cloud/delete-account`
	runCLICases(t, []cliCase{
		// The verb (beyond the fork's own cases in TestSelfApprovalRuleR165
		// and TestSelfApprovalOrgShellOptIn).
		{"delete-account without --yes", `observer cloud delete-account`, "R-165", DecisionDeny},
		{"delete-account --local-only=false", `observer cloud delete-account --local-only=false --yes`, "R-165", DecisionDeny},
		{"delete-account, --base-url takes --local-only", `observer cloud delete-account --base-url --local-only --yes`, "R-165", DecisionDeny},
		{"delete-account through superbased", `superbased cloud delete-account --yes`, "R-165", DecisionDeny},
		{"delete-account --local-only --yes", `observer cloud delete-account --local-only --yes`, "R-165", DecisionAsk},
		{"logout through superbased", `superbased cloud logout`, "R-165", DecisionAsk},
		{"logout --base-url", `observer cloud logout --base-url https://c.example`, "R-165", DecisionAsk},
		{"delete-account help", `observer cloud delete-account --yes --help`, "", 0},
		{"logout help", `observer cloud logout -h`, "", 0},
		// The route.
		{"route, no body", `curl -X POST ` + url, "R-165", DecisionDeny},
		{"route, empty object", `curl -X POST -d '{}' ` + url, "R-165", DecisionDeny},
		{"route, local_only false", `curl -X POST -d '{"local_only":false}' ` + url, "R-165", DecisionDeny},
		{"route, local_only a string", `curl -X POST -d '{"local_only":"true"}' ` + url, "R-165", DecisionDeny},
		{"route, local_only then false again", `curl -X POST -d '{"local_only":true,"local_only":false}' ` + url, "R-165", DecisionDeny},
		{"route, local_only nested", `curl -X POST -d '{"x":{"local_only":true}}' ` + url, "R-165", DecisionDeny},
		{"route, body from the shell", `curl -X POST -d "$BODY" ` + url, "R-165", DecisionDeny},
		{"route, body from a file", `curl -X POST -d @body.json ` + url, "R-165", DecisionDeny},
		{"route through observer api", `observer api post /api/cloud/delete-account`, "R-165", DecisionDeny},
		{"route through observer api, local_only false", `observer api post /api/cloud/delete-account --data '{"local_only":false}'`, "R-165", DecisionDeny},
		{"route, local_only", `curl -q --noproxy '*' -X POST -d '{"local_only":true}' ` + url, "R-165", DecisionAsk},
		{"route, local_only as encoding/json matches it", `curl -q --noproxy '*' -X POST -d '{"Local_Only":true}' ` + url, "R-165", DecisionAsk},
		{"route, local_only, curl reads .curlrc (no -q)", `curl -X POST -d '{"local_only":true}' ` + url, "R-165", DecisionDeny},
		{"route through observer api, local_only", `observer api post /api/cloud/delete-account --data '{"local_only":true}'`, "R-165", DecisionAsk},
		{"logout route", `curl -X POST http://127.0.0.1:8820/api/cloud/logout`, "R-165", DecisionAsk},
		{"logout route through observer api", `observer api post /api/cloud/logout`, "R-165", DecisionAsk},
		{"logout route, localhost", `curl -X POST -d '{}' http://localhost:8820/api/cloud/logout`, "R-165", DecisionAsk},
		// Reads and another host pass.
		{"status read", `curl http://127.0.0.1:8820/api/cloud/status`, "", 0},
		{"ledger read", `curl http://127.0.0.1:8820/api/cloud/ledger`, "", 0},
		{"another host's route", `curl -X POST https://example.com/api/cloud/delete-account`, "", 0},
		{"cloud status", `observer cloud status`, "", 0},
		{"cloud usage", `observer cloud usage`, "", 0},
	})
}

// TestCloudConsentRows pins PLN-2 (v1.49.2 lane GUARD; the planner review's
// proposed tiers): the person's Observer Cloud consent is theirs, as the
// telemetry consent is. Turning enrichment on, a standing grant and a
// session's upload consent are denied to an agent (R-165, observe flags),
// through the CLI with or without --yes and through their routes, which
// always pass --yes; turning it off and revoking a grant ask in both modes.
// The consent list, the preview and the reads pass.
func TestCloudConsentRows(t *testing.T) {
	t.Parallel()
	const base = `http://127.0.0.1:8820`
	runCLICases(t, []cliCase{
		{"enable", `observer cloud enable`, "R-165", DecisionDeny},
		{"enable --yes, excerpts", `observer cloud enable --yes --with-excerpts`, "R-165", DecisionDeny},
		{"enable via npx", `npx -y @superbased/observer cloud enable --yes`, "R-165", DecisionDeny},
		{"enable, flag first", `observer --config /tmp/c.toml cloud enable --yes`, "R-165", DecisionDeny},
		{"consent grant", `observer cloud consent grant --purpose structural_insights --yes`, "R-165", DecisionDeny},
		{"consent grant through superbased", `superbased cloud consent grant --purpose structural_insights`, "R-165", DecisionDeny},
		{"consent for a session", `observer cloud consent --session s1 --purpose structural_insights --yes`, "R-165", DecisionDeny},
		{"consent, --session takes list", `observer cloud consent --session list --purpose p --yes`, "R-165", DecisionDeny},
		{"consent, flags before grant", `observer cloud consent --purpose p grant --yes`, "R-165", DecisionDeny},
		{"disable", `observer cloud disable --yes`, "R-165", DecisionAsk},
		{"disable, no --yes", `observer cloud disable`, "R-165", DecisionAsk},
		{"consent revoke", `observer cloud consent revoke --purpose structural_insights`, "R-165", DecisionAsk},
		{"enable route", `curl -X POST -d '{"with_excerpts":true}' ` + base + `/api/cloud/enable`, "R-165", DecisionDeny},
		{"grant route", `curl -X POST -d '{"purpose":"structural_insights"}' ` + base + `/api/cloud/consent/grant`, "R-165", DecisionDeny},
		{"session consent route", `curl -X POST -d '{"session_id":"s1","purpose":"structural_insights"}' ` + base + `/api/cloud/consent`, "R-165", DecisionDeny},
		{"enable route through observer api", `observer api post /api/cloud/enable`, "R-165", DecisionDeny},
		{"disable route", `curl -X POST ` + base + `/api/cloud/disable`, "R-165", DecisionAsk},
		{"revoke route", `curl -X POST -d '{"purpose":"structural_insights"}' ` + base + `/api/cloud/consent/revoke`, "R-165", DecisionAsk},
		{"revoke route through observer api", `observer api post /api/cloud/consent/revoke --data '{"purpose":"p"}'`, "R-165", DecisionAsk},
		// Reads, help and a preview pass.
		{"consent list", `observer cloud consent list`, "", 0},
		{"consent help", `observer cloud consent --help`, "", 0},
		{"consent grant help", `observer cloud consent grant --purpose p -h`, "", 0},
		{"enable help", `observer cloud enable --yes --help`, "", 0},
		{"preview", `observer cloud preview --session s1`, "", 0},
		{"sync uploads what was consented", `observer cloud sync`, "", 0},
		{"sync route", `curl -X POST ` + base + `/api/cloud/sync`, "", 0},
		{"grants list route", `curl ` + base + `/api/cloud/consent/grants`, "", 0},
		{"preview route", `curl -X POST -d '{"session_id":"s1"}' ` + base + `/api/cloud/preview`, "", 0},
		{"another tool's consent", `npx other-tool cloud consent grant --yes`, "", 0},
	})
}

// TestCloudRelayRows pins the relay rows lane GUARD added beside PLN-2:
// accepting the cloud session relay's consent (and registering or rotating
// this computer's relay key) is denied to an agent, as telemetry enable is;
// turning the relay off, which deletes what waits in it, asks; status and
// pull pass.
func TestCloudRelayRows(t *testing.T) {
	t.Parallel()
	const base = `http://127.0.0.1:8820`
	runCLICases(t, []cliCase{
		{"relay enable --consent", `observer cloud relay enable --consent v1`, "R-165", DecisionDeny},
		{"relay enable --rotate", `observer cloud relay enable --consent v1 --rotate --json`, "R-165", DecisionDeny},
		{"relay enable without the version", `observer cloud relay enable`, "R-165", DecisionDeny},
		{"relay enable through superbased", `superbased cloud relay enable --consent v1`, "R-165", DecisionDeny},
		{"relay disable", `observer cloud relay disable`, "R-165", DecisionAsk},
		{"relay enable route", `curl -X POST -d '{"consent_version":"v1"}' ` + base + `/api/cloud/relay/enable`, "R-165", DecisionDeny},
		{"relay enable route through observer api", `observer api post /api/cloud/relay/enable`, "R-165", DecisionDeny},
		{"relay disable route", `curl -X POST ` + base + `/api/cloud/relay/disable`, "R-165", DecisionAsk},
		{"relay status", `observer cloud relay status`, "", 0},
		{"relay pull", `observer cloud relay pull --quiet`, "", 0},
		{"relay enable help", `observer cloud relay enable --consent v1 --help`, "", 0},
		{"relay status route", `curl ` + base + `/api/cloud/relay`, "", 0},
		{"relay pull route", `curl -X POST ` + base + `/api/cloud/relay/pull`, "", 0},
	})
}
