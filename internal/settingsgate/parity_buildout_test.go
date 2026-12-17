package settingsgate

import (
	"bufio"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/configschema"
	"github.com/marmutapp/superbased-observer/internal/testsupport/publictree"
)

// schemaBaselineFile freezes the machine schema's leaf paths at the commit
// before the Plane A build-out (fc5ce34e86). The build-out's machine keys are
// DERIVED from it (review E-52): every current schema leaf not in the
// baseline. The hand list this replaces had already missed
// observability.alerts.pagerduty_routing_key (lane C9).
const schemaBaselineFile = "testdata/schema-leaves-before-buildout.txt"

// notBuildOutKeys are leaves added after the baseline by work outside the
// Plane A build-out (a merge from main), each with its reason. A key here is
// outside principle 10's Plane A scope on purpose.
// sdkSandboxKeyReason excepts the SDK sandbox's keys (apps.sandbox,
// docs/sdk-sandbox.md): sandbox settings beside [terminal.sandbox], set in
// the config file, the CLI or the sandbox card's App sandbox limits group,
// and a D19 budget family (SDKSBX-7) an agent only proposes; not an AI Apps
// observability key.
const sdkSandboxKeyReason = "the SDK sandbox's limits and backend (apps.sandbox): a sandbox setting beside [terminal.sandbox], gated as a D19 budget family, not an AI Apps observability key"

// surfaceKeyReason excepts the Domains check's request limits (security gap
// closure C3).
const surfaceKeyReason = "the Domains check's request limits ([security.surface]): a code security setting, not an AI Apps observability key"

var notBuildOutKeys = map[string]string{
	"dashboard.client_token_file":              "the loopback dashboard's per-install client token file (security ledger PSA-1): a node dashboard access setting, not Plane A",
	"dashboard.require_client_token":           "the loopback dashboard's opt-in client token switch (security ledger PSA-1): a node dashboard access setting, not Plane A",
	"launch.start_daemon":                      "the launchers' daemon autostart (L-169, feat/launcher-autostart): a coding-agent launcher setting, not Plane A",
	"launch.start_daemon_wait_seconds":         "the launchers' daemon autostart wait (L-169, feat/launcher-autostart): a coding-agent launcher setting, not Plane A",
	"proxy.app_lanes.budget":                   appLaneKeyReason,
	"proxy.app_lanes.include_usage":            appLaneKeyReason,
	"proxy.app_lanes.models":                   appLaneKeyReason,
	"proxy.app_lanes.worst_case_output_tokens": appLaneKeyReason,
	"proxy.zen_pass_through":                   "the keyless OpenCode Zen pass-through switch (fork review ZEN-3): a coding-agent proxy setting, not Plane A",

	"terminal.sandbox.apps.backend":              sdkSandboxKeyReason,
	"terminal.sandbox.apps.box_minutes_per_day":  sdkSandboxKeyReason,
	"terminal.sandbox.apps.boxes_at_once":        sdkSandboxKeyReason,
	"terminal.sandbox.apps.max_lifetime_seconds": sdkSandboxKeyReason,
	"terminal.sandbox.apps.runs_per_minute":      sdkSandboxKeyReason,
	"terminal.sandbox.apps.timeout_seconds":      sdkSandboxKeyReason,

	"security.surface.max_requests_per_host": surfaceKeyReason,
	"security.surface.rate_per_second":       surfaceKeyReason,

	"security.upgrade_trial.step_timeout_seconds": upgradeTrialKeyReason,
	"security.upgrade_trial.output_tail_bytes":    upgradeTrialKeyReason,
	"security.upgrade_trial.diff_max_bytes":       upgradeTrialKeyReason,

	"security.assessments.llmrt_enabled":                 llmrtKeyReason,
	"security.assessments.llmrt_max_requests":            llmrtKeyReason,
	"security.assessments.llmrt_pace_rps":                llmrtKeyReason,
	"security.assessments.llmrt_max_output_tokens":       llmrtKeyReason,
	"security.assessments.llmrt_variants_per_probe":      llmrtKeyReason,
	"security.assessments.llmrt_controls":                llmrtKeyReason,
	"security.assessments.llmrt_allow_billed_upstream":   llmrtKeyReason,
	"security.assessments.llmrt_allowed_hosts":           llmrtKeyReason,
	"security.assessments.llmrt_request_timeout_seconds": llmrtKeyReason,
	"security.assessments.llmrt_stop_after_errors":       llmrtKeyReason,

	"security.assessments.box_enabled":       boxKeyReason,
	"security.assessments.box_min_isolation": boxKeyReason,
	"security.assessments.box_steps":         boxKeyReason,
	"security.assessments.box_scan_minutes":  boxKeyReason,

	"security.assessments.replay_ready_wait_seconds": replayKeyReason,
	"security.assessments.replay_copy_max_mib":       replayKeyReason,
	"security.assessments.api_max_requests":          apiTestKeyReason,
	"security.assessments.api_timeout_seconds":       apiTestKeyReason,
	"security.assessments.api_max_body_kib":          apiTestKeyReason,
	"security.assessments.pentest_second_pass":       secondPassKeyReason,
	"security.assessments.record":                    recordKeyReason,
	"security.assessments.record_max_mib":            recordKeyReason,
	"security.assessments.due_after_release":         dueKeyReason,
	"security.assessments.due_after_days":            dueKeyReason,
	"security.assessments.due_without_run":           dueKeyReason,

	"terminal.sandbox.sandhold.allow_pause":          sandholdKeyReason,
	"terminal.sandbox.sandhold.box_binary":           sandholdKeyReason,
	"terminal.sandbox.sandhold.max_lifetime_seconds": sandholdKeyReason,
	"terminal.sandbox.sandhold.template":             sandholdKeyReason,
	"terminal.sandbox.sandhold.timeout_seconds":      sandholdKeyReason,

	"terminal.sandbox.hosted.model_route": hostedModelRouteReason,

	"security.assessments.box_extra_hosts": "the box assessment's extra hosts switch (from Rahul Raj's fork, ported onto the box assessment): a local Code security setting in [security.assessments], whose surfaces are Settings > Code security, the plan's tick and --no-extra-hosts; not a Plane A build-out key",

	"telemetry.batch_interval_seconds": telemetryKeyReason,
	"telemetry.enabled":                telemetryKeyReason,
	"telemetry.endpoint":               telemetryKeyReason,
	"telemetry.install_token_file":     telemetryKeyReason,
	"telemetry.max_batch_bytes":        telemetryKeyReason,
	"telemetry.tier":                   telemetryKeyReason,

	"terminal.launch.auto_confirm_agent": "the owner switch for confirming an agent's terminal launch (from Rahul Raj's fork, off by default): a coding-agent terminal setting, not a Plane A build-out key",
}

// telemetryKeyReason: the usage telemetry rail's settings (from Rahul Raj's
// fork; PRIVACY.md, ledger TELEM-1 to TELEM-6) sit in [telemetry]; their
// surfaces are config.toml, `observer telemetry` and Settings > Account,
// outside the SDK build-out's observability scope.
const telemetryKeyReason = "the usage telemetry rail's setting (PRIVACY.md, ledger TELEM-1): a [telemetry] key set in config.toml, with `observer telemetry` or in Settings > Account, outside the SDK build-out's observability scope"

// boxKeyReason: the box assessment's four local settings (lane P4-BOXASSESS)
// sit in the security block's [security.assessments] table like the LLM red
// team's; their surface is the Code security Settings card and `observer config
// set`, outside the build-out's observability scope.
const boxKeyReason = "the box assessment's local setting (lane P4-BOXASSESS): a [security.assessments] key of the agent-run security assessments module, whose surface is the Code security Settings card and `observer config set`, outside the SDK build-out's observability scope"

// apiTestKeyReason excepts the API access test's three local settings (lane A5): the request, timeout and body limits of a test of the developer's own app; a [security.assessments] key of the agent-run security assessments module, whose surface is the Code security Settings card and `observer config set`, outside the SDK build-out's observability scope.
const apiTestKeyReason = "the API access test's local setting (lane A5): a [security.assessments] key of the agent-run security assessments module, whose surface is the Code security Settings card and `observer config set`, outside the SDK build-out's observability scope"

// replayKeyReason excepts the replay's two local settings (lane A2): how long a
// replay waits for the app and how large a project it copies, both
// [security.assessments] keys of the same module.
const replayKeyReason = "the clean-box replay's local setting (lane A2): a [security.assessments] key of the agent-run security assessments module, whose surface is the Code security Settings card and `observer config set`, outside the SDK build-out's observability scope"

// recordKeyReason excepts the live recording's two local settings (lane A3):
// whether a pen test box is recorded and how large the recording may grow.
const recordKeyReason = "the live recording's local setting (lane A3): a [security.assessments] key of the agent-run security assessments module, whose surface is the Code security Settings card and `observer config set`, outside the SDK build-out's observability scope"

// secondPassKeyReason excepts the pen test's second pass setting: whether a
// penetration test that stops early is continued in the same box. A
// [security.assessments] key of the agent-run security assessments module, outside
// the build-out's observability scope.
const secondPassKeyReason = "the penetration test's second pass local setting: a [security.assessments] key of the agent-run security assessments module, whose surface is the Code security Settings card and `observer config set`, outside the SDK build-out's observability scope"

// dueKeyReason excepts the Due reminder's three local settings (lane A8, beta):
// which rules make a project show as Due for another pen test (a newer release,
// a number of days, no pen test yet). A [security.assessments] key of the
// agent-run security assessments module, outside the build-out's observability
// scope.
const dueKeyReason = "the Due reminder's local setting (lane A8): a [security.assessments] key of the agent-run security assessments module, whose surface is the Code security Settings card and `observer config set`, outside the SDK build-out's observability scope"

// hostedModelRouteReason: the hosted sandbox's model route (v1.49.1 SandHold
// phase 3, the AI gateway as a SandHold box's model route) sits in
// [terminal.sandbox.hosted], a coding-agent terminal sandbox block; its
// surface is the hosted sandbox panel under Terminals > Sandboxes and
// `observer config set`, outside the SDK build-out's observability scope.
const hostedModelRouteReason = "the hosted sandbox's model route (v1.49.1 SandHold phase 3): a [terminal.sandbox.hosted] key of the coding-agent terminal sandbox, whose surface is the hosted sandbox panel under Terminals > Sandboxes and `observer config set`, outside the SDK build-out's observability scope"

// sandholdKeyReason: the SandHold sandbox row's settings (v1.49.1 SandHold
// phase 1) sit in [terminal.sandbox.sandhold], a coding-agent terminal
// sandbox block; their surface is the SandHold card under Terminals >
// Sandboxes and `observer config set`, outside the SDK build-out's
// observability scope.
const sandholdKeyReason = "the SandHold sandbox row's setting (v1.49.1 SandHold phase 1): a [terminal.sandbox.sandhold] key of the coding-agent terminal sandbox, whose surface is the SandHold card under Terminals > Sandboxes and `observer config set`, outside the SDK build-out's observability scope"

// llmrtKeyReason: the LLM red team's ten local settings (lane
// W3-SECASSESS-LLMRT) sit in the security block's [security.assessments] table,
// not the SDK build-out's observability block; their surface is the Code
// security Settings card and `observer config set`, outside the build-out's
// observability scope.
const llmrtKeyReason = "the LLM red team's local setting (lane W3-SECASSESS-LLMRT): a [security.assessments] key of the agent-run security assessments module, whose surface is the Code security Settings card and `observer config set`, outside the SDK build-out's observability scope"

// upgradeTrialKeyReason excepts the limits of "Try this upgrade" (security
// gap closure plan section 3 S7): a Code security setting, not an AI Apps
// observability key.
const upgradeTrialKeyReason = "the limits of Try this upgrade (security gap closure S7): a [security.upgrade_trial] key of the dependency scan, set in the config file or `observer config set`, outside the SDK build-out's observability scope"

// appLaneKeyReason: the machine's local app lane keys (hosted AI gateway arc
// lane L7, decision 8) sit in the proxy block, not the SDK build-out's
// observability block; their surface is `observer apps lane add|list|remove`
// and the dashboard's Model calls page (L9). Widening isPlaneAKey to them
// shows proxy.app_lanes.models has no UI, CLI or MCP path yet (a follow-up
// for the lead, named in the arc's final fold report).
const appLaneKeyReason = "the machine's local app lane (hosted AI gateway arc L7, decision 8): a proxy-block setting whose surface is the apps lane commands and the Model calls page, outside the SDK build-out's observability scope"

// buildOutMachineKeys derives the build-out's machine keys from the schema:
// every current leaf that is not in the frozen baseline.
func buildOutMachineKeys(t *testing.T) []string {
	t.Helper()
	f, err := os.Open(schemaBaselineFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	before := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" && !strings.HasPrefix(line, "#") {
			before[line] = true
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(before) < 500 {
		t.Fatalf("%s holds %d leaves; the baseline is incomplete", schemaBaselineFile, len(before))
	}
	var out []string
	for _, l := range configschema.Leaves() {
		if !before[l.Path] {
			out = append(out, l.Path)
		}
	}
	sort.Strings(out)
	return out
}

// orgFileOnlyKeys are the org server keys the build-out added that are
// edited in the org config file only, each with its reason (principle 10's
// org-side allow-list; the org config is outside the machine schema, so it
// is checked against the generated org key inventory).
var orgFileOnlyKeys = map[string]string{
	"gateway.public_url": "the address members' SDKs are told to send to; a deployment fact the operator sets with the gateway listener and the TLS terminator, not a dashboard choice (lane B6)",
}

// TestTheParityScopeCoversEveryBuildOutKey: each machine key the build-out
// added (derived from the schema, not listed by hand) is inside the parity
// gate's scope, so TestEveryPlaneAKeyIsReachableFromUICLIAndMCP checks it,
// or is named in notBuildOutKeys with a reason. A new key under another
// block fails here until isPlaneAKey covers it (review R-B28, E-52).
func TestTheParityScopeCoversEveryBuildOutKey(t *testing.T) {
	derived := buildOutMachineKeys(t)
	have := map[string]bool{}
	for _, k := range derived {
		have[k] = true
		if why, ok := notBuildOutKeys[k]; ok {
			if strings.TrimSpace(why) == "" {
				t.Errorf("%s is excepted with no reason", k)
			}
			continue
		}
		l, _ := configschema.Lookup(k)
		if !isPlaneAKey(l) {
			t.Errorf("build-out key %s is outside the parity gate's scope (isPlaneAKey); widen the scope or name it in notBuildOutKeys with a reason", k)
		}
	}
	for k := range notBuildOutKeys {
		if !have[k] {
			t.Errorf("notBuildOutKeys names %s, which is not a key added after the baseline", k)
		}
	}
	// The keys the build-out is known to have added, the one the old hand
	// list missed included: the derivation must find each.
	for _, k := range []string{
		"observability.alerts.pagerduty_routing_key",
		"observability.alerts.slack_webhook_url",
		"observability.sdk.destination",
		"observability.sdk.gateway_url",
		"observability.store_content",
	} {
		if !have[k] {
			t.Errorf("the derived build-out key set misses %s", k)
		}
	}
}

// TestACardRenderedLeafIsClaimedByItsCard narrows "UI" from "the section id
// appears in Settings.tsx" to "a control renders it": the generic section
// renders every writable leaf except the field paths a bespoke card claims,
// so each claimed path must be a real leaf of the section and must be named
// by the card's own source.
func TestACardRenderedLeafIsClaimedByItsCard(t *testing.T) {
	src, err := os.ReadFile("../../web/src/pages/settings/SdkDestinationCard.tsx")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`SDK_DESTINATION_FIELDS = \[([^\]]*)\]`).FindSubmatch(src)
	if m == nil {
		t.Fatal("SDK_DESTINATION_FIELDS not found in SdkDestinationCard.tsx")
	}
	byField := map[string]configschema.Leaf{}
	for _, l := range configschema.Leaves() {
		byField[l.FieldPath] = l
	}
	for _, q := range regexp.MustCompile(`"([A-Za-z.]+)"`).FindAllSubmatch(m[1], -1) {
		fp := string(q[1])
		l, ok := byField[fp]
		if !ok || l.Section != "observability" {
			t.Errorf("the SDK destination card claims %s, which is no observability leaf; the generic section would hide a key nothing renders", fp)
			continue
		}
		last := fp[strings.LastIndex(fp, ".")+1:]
		if strings.Count(string(src), last) < 2 {
			t.Errorf("the SDK destination card claims %s but its source never renders %s", fp, last)
		}
	}
}

// TestOrgFileOnlyKeysExist: every org-side exception names a key in the
// generated org key inventory, so a renamed key cannot leave a stale reason.
func TestOrgFileOnlyKeysExist(t *testing.T) {
	publictree.Skip(t, "the org server config inventory (internal/orgserver/config/keyclass_inventory.tsv)")
	f, err := os.Open("../orgserver/config/keyclass_inventory.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	have := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if line := sc.Text(); line != "" && !strings.HasPrefix(line, "#") {
			have[strings.SplitN(line, "\t", 2)[0]] = true
		}
	}
	for k, why := range orgFileOnlyKeys {
		if !have[k] {
			t.Errorf("org exception %s names no org config key", k)
		}
		if strings.TrimSpace(why) == "" {
			t.Errorf("org exception %s has no reason", k)
		}
	}
}
