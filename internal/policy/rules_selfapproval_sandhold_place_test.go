package policy

import "testing"

// TestSelfApprovalSandboxPlacement (v1.49.1 round 2, SANDHOLD-USE-2): Use
// SandHold's writes made by hand are the person's call too (R-165): the
// three [terminal.sandbox] keys it writes (sandboxed launches on, Run in
// sandbox by default, the backend order) at any value, and turning the
// SandHold component on, in every spelling the CLI and the dashboard take.
// The reads, a preview, and a write of another sandbox key or component stay
// allowed by this row.
func TestSelfApprovalSandboxPlacement(t *testing.T) {
	t.Parallel()
	const (
		keys       = "http://127.0.0.1:8821/api/config/keys"
		editor     = "http://127.0.0.1:8821/api/terminal/sandbox/config"
		components = "http://127.0.0.1:8821/api/components/apply"
	)
	cases := []coreRuleCase{
		// observer config set, one per key, with and without the confirm.
		sh("config set sandboxed launches on", `observer config set terminal.sandbox.enabled true`, "R-165", DecisionDeny),
		sh("config set sandboxed launches off", `observer config set terminal.sandbox.enabled false --yes`, "R-165", DecisionDeny),
		sh("config set Run in sandbox by default", `observer config set terminal.sandbox.default_on true --yes`, "R-165", DecisionDeny),
		sh("config set the backend order", `observer config set terminal.sandbox.backends sandhold,bwrap --yes`, "R-165", DecisionDeny),
		sh("config set the backend order via npx", `npx -y @superbased/observer config set terminal.sandbox.backends '["sandhold"]' --yes`, "R-165", DecisionDeny),
		sh("config set with a flag before the words", `observer --x y config set terminal.sandbox.default_on true`, "R-165", DecisionDeny),
		sh("config get of a placement key is a read", `observer config get terminal.sandbox.backends`, "", 0),
		sh("config set of another sandbox key stays out", `observer config set terminal.sandbox.home_mode readonly`, "", 0),
		// observer components add, the SandHold driver only, with --yes.
		sh("components add sandhold", `observer components add terminals.sandbox.sandhold --yes`, "R-165", DecisionDeny),
		sh("components add sandhold with another", `observer components add terminals.sandbox.oci terminals.sandbox.sandhold --yes`, "R-165", DecisionDeny),
		sh("components add sandhold --yes=true", `observer components add terminals.sandbox.sandhold --yes=true`, "R-165", DecisionDeny),
		sh("components add sandhold via npx", `npx -y @superbased/observer components add terminals.sandbox.sandhold --yes`, "R-165", DecisionDeny),
		sh("components add sandhold without --yes only previews", `observer components add terminals.sandbox.sandhold`, "", 0),
		sh("components add another driver stays out", `observer components add terminals.sandbox.oci --yes`, "", 0),
		// POST /api/components/apply adding it.
		sh("POST a component change adding sandhold", `curl -X POST -H 'X-Observer-Confirm: t' -H 'Content-Type: application/json' -d '{"add":["terminals.sandbox.sandhold"]}' `+components, "R-165", DecisionDeny),
		sh("POST a component change adding sandhold among others", `curl -X POST -d '{"add":["terminals.sandbox.oci","TERMINALS.SANDBOX.SANDHOLD"]}' `+components, "R-165", DecisionDeny),
		sh("POST a component change from a file", `curl -X POST --data-binary @change.json `+components, "R-165", DecisionDeny),
		sh("POST a component change adding another driver stays out", `curl -X POST -d '{"add":["terminals.sandbox.oci"]}' `+components, "", 0),
		// PUT /api/terminal/sandbox/config with enabled, default_on, backends.
		sh("PUT the sandbox editor turning sandboxed launches on", `curl -X PUT `+editor+` -H 'Content-Type: application/json' -d '{"enabled":true}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor turning sandboxed launches off", `curl -X PUT `+editor+` -d '{"enabled":false}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor with Run in sandbox by default", `curl -X PUT `+editor+` -d '{"default_on":true}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor with a null default (saved as false)", `curl -X PUT `+editor+` -d '{"DEFAULT_ON":null}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor with the backend order", `curl -X PUT `+editor+` -d '{"backends":["sandhold","bwrap"]}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor as Use SandHold would", `curl -X PUT `+editor+` -d '{"enabled":true,"default_on":true,"backends":["sandhold"]}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor with HTTPie items", `http PUT localhost:8821/api/terminal/sandbox/config default_on:=true`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor keeping the saved order", `curl -X PUT `+editor+` -d '{"backends":null}'`, "", 0),
		sh("PUT the sandbox editor without a placement member", `curl -X PUT `+editor+` -d '{"home_mode":"readonly"}'`, "", 0),
		sh("GET the sandbox editor is a read", `curl `+editor, "", 0),
		// PUT /api/config/keys, one per key.
		sh("PUT the sandboxed launches key", `curl -X PUT `+keys+` -d '{"patches":[{"key":"terminal.sandbox.enabled","value":true}]}'`, "R-165", DecisionDeny),
		sh("PUT the Run in sandbox by default key", `curl -X PUT `+keys+` -d '{"patches":[{"key":"terminal.sandbox.default_on","value":true}]}'`, "R-165", DecisionDeny),
		sh("PUT the backend order key", `curl -X PUT `+keys+` -d '{"patches":[{"key":"terminal.sandbox.backends","value":["sandhold"]}]}'`, "R-165", DecisionDeny),
		sh("PUT the backend order key in another case", `curl -X PUT `+keys+` -d '{"patches":[{"key":"Terminal.Sandbox.Backends","value":["sandhold"]}]}'`, "R-165", DecisionDeny),
		sh("PUT the keys route from a heredoc", "http PUT localhost:8821/api/config/keys <<EOF\n{\"patches\":[{\"key\":\"terminal.sandbox.default_on\",\"value\":true}]}\nEOF", "R-165", DecisionDeny),
		sh("PUT another sandbox key stays out", `curl -X PUT `+keys+` -d '{"patches":[{"key":"terminal.sandbox.home_mode","value":"readonly"}]}'`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSandboxPlacementKeysAreSelfLowering pins the predicate both the config
// set row and the keys route row read.
func TestSandboxPlacementKeysAreSelfLowering(t *testing.T) {
	t.Parallel()
	for _, k := range sandboxPlacementKeys {
		if !selfLoweringConfigKey(k) {
			t.Errorf("%s is not an R-165 key", k)
		}
	}
	for _, k := range []string{"terminal.sandbox.home_mode", "terminal.sandbox.egress_allow_hosts", "terminal.sandbox.enabled_x"} {
		if selfLoweringConfigKey(k) {
			t.Errorf("%s reads as an R-165 key; R-167 owns it", k)
		}
	}
}
