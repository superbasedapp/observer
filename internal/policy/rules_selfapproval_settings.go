package policy

import (
	"regexp"
	"strings"
)

// settingsApprovalPrefixes are the D19 security-sensitive config key families
// (Plane A W2-8) beyond selfLoweringSections: what is shared, what content is
// captured, where requests and data go, admission and the SDK destination.
// An agent changes them only through MCP set_setting, which files a proposal
// the person approves; `observer config set` and PUT /api/config/keys of one
// of these keys are R-165 self-approvals.
//
// The list mirrors internal/settingsgate's approval families (this package
// stays import-free); settingsgate's TestPolicyCoversEveryApprovalFamily
// fails when the two drift.
var settingsApprovalPrefixes = []string{
	"org_client.share",
	"observability.store_content",
	"observer.process.network.capture_bodies",
	"observability.egress",
	"observability.judge",
	"observability.admission.judge",
	"observability.eval.judge_base_url",
	// The whole admission block (review finding R-B07): its scope, its
	// prefilter and secret_remote_judge decide what admission checks and
	// where, as much as its mode does. observability.enabled turns the app
	// subsystem, admission included, on or off.
	"observability.admission",
	"observability.enabled",
	"observability.sdk",
	// Review E-24 (ruling D29): judge sampling and model, proxied-turn
	// trace synthesis, alerting on/off and the machine's database path.
	"observability.eval.online_sample_rate",
	"observability.eval.online_scorers",
	"observability.eval.judge_model",
	"observability.proxy_turn_traces",
	"observability.alerts.enabled",
	"observer.db_path",
	// The SDK sandbox's limits and backend (SDKSBX-7): R-167 owns the rest
	// of [terminal.sandbox], but not this table, so its keys are R-165's.
	"terminal.sandbox.apps",
}

// sandboxPlacementKeys are the three [terminal.sandbox] keys Use SandHold
// writes (v1.49.1 round 2, SANDHOLD-USE-2): whether sandboxed launches are
// on, whether Run in sandbox is on by default, and the backend order. With
// sandhold first in the order, a sandboxed run's files go to a SandHold node,
// and turning either switch off runs agents unsandboxed, so each is the
// person's at any value. R-167 owns the rest of [terminal.sandbox]
// (sensitiveKeysOwnedElsewhere); MCP set_setting already only proposes them
// (they are sensitive-tier leaves). The sandbox editor's form is
// sandboxPlacementEditorBody, the component's sandholdComponentAddBody.
var sandboxPlacementKeys = []string{
	"terminal.sandbox.enabled",
	"terminal.sandbox.default_on",
	"terminal.sandbox.backends",
}

// sandholdComponentID is the SandHold driver's component id.
const sandholdComponentID = "terminals.sandbox.sandhold"

// isSandholdComponent reports whether a component id is the SandHold driver
// (any case: a spelling the server refuses counts, fail closed).
func isSandholdComponent(id string) bool {
	return strings.EqualFold(strings.TrimSpace(id), sandholdComponentID)
}

// namesSandholdComponent reports whether a `components add` argument list
// names the SandHold driver.
func namesSandholdComponent(ids []string) bool {
	for _, id := range ids {
		if isSandholdComponent(id) {
			return true
		}
	}
	return false
}

// sandholdComponentAddList is sandholdComponentAddBody's text fallback.
var sandholdComponentAddList = componentListText("add", regexp.QuoteMeta(sandholdComponentID))

// sandholdComponentAddBody: a component change whose add list names the
// SandHold driver (an unreadable body counts).
func sandholdComponentAddBody(cmd *Command) bool {
	return bodyMemberLowers(cmd, "add", jsonListNames(isSandholdComponent)) || bodyMatches(cmd, sandholdComponentAddList)
}

// sandboxPlacementMemberText is sandboxPlacementEditorBody's text fallback:
// an enabled or default_on member set to anything, null included (the
// editor keeps the saved value for a missing or null one, but the row does
// not lean on that), or a backends member set to anything but null.
var sandboxPlacementMemberText = regexp.MustCompile(`(?i)(?:^|\W)(?:(?:enabled|default_on)\\?["']?\s*[:=]|backends\\?["']?\s*[:=]\s*[^\sn])`)

// sandboxPlacementEditorBody: a sandbox settings editor save that sets
// enabled or default_on (any value counts, null included: the editor keeps
// the saved value for a missing or null one since SANDHOLD-USE-2 round 3,
// and the row stays as wide as it was) or backends (null keeps the saved
// order), at any depth and in any case, as encoding/json reads it. A body
// the matcher cannot decode counts; with no body seen it reads the command
// text (the MXC tier row's rule).
func sandboxPlacementEditorBody(cmd *Command) bool {
	n, st := requestJSONBody(cmd)
	switch st {
	case bodyUndecodable:
		return true
	case bodyDecoded:
		hit := false
		for _, m := range []string{"enabled", "default_on"} {
			n.walkMembers(m, func(*jsonNode) { hit = true })
		}
		n.walkMembers("backends", func(v *jsonNode) { hit = hit || v.kind != jsonNull })
		return hit
	case bodyNone:
		for _, s := range []string{cmd.Raw, cmd.Heredoc, cmd.Payload} {
			if s != "" && sandboxPlacementMemberText.MatchString(s) {
				return true
			}
		}
	}
	return false
}

// sandboxAppsMemberText is sandboxAppsEditorBody's text fallback: an apps
// member set to anything but null (a value that starts with "n").
var sandboxAppsMemberText = regexp.MustCompile(`(?i)(?:^|\W)apps\\?["']?\s*[:=]\s*[^\sn]`)

// sandboxAppsEditorBody: a sandbox settings editor body that sets
// [terminal.sandbox.apps] (SDKSBX-7): an apps member, at any depth and in
// any case (as encoding/json reads it), whose value is not null (null
// keeps the saved block). A body the matcher cannot decode counts, as it
// does for bodyMemberLowers: R-167 denies every one on that route too
// (rules_sandboxallow.go), but this row does not lean on it. When the
// matcher sees no body it reads the command text (the MXC tier row's
// rule).
func sandboxAppsEditorBody(cmd *Command) bool {
	n, st := requestJSONBody(cmd)
	switch st {
	case bodyUndecodable:
		return true
	case bodyDecoded:
		hit := false
		n.walkMembers("apps", func(v *jsonNode) {
			hit = hit || v.kind != jsonNull
		})
		return hit
	case bodyNone:
		for _, s := range []string{cmd.Raw, cmd.Heredoc, cmd.Payload} {
			if s != "" && sandboxAppsMemberText.MatchString(s) {
				return true
			}
		}
	}
	return false
}

// settingsApprovalConfigKey reports whether key is in a D19 family, is a
// sensitive-tier leaf (sensitiveConfigKeys) or is one of the sandbox's
// placement keys (sandboxPlacementKeys).
func settingsApprovalConfigKey(key string) bool {
	for _, list := range [][]string{settingsApprovalPrefixes, sensitiveConfigKeys, sandboxPlacementKeys} {
		for _, p := range list {
			if strings.EqualFold(key, p) || hasFoldPrefix(key, p+".") {
				return true
			}
		}
	}
	return false
}

// selfLoweringKeyText is the text fallback of selfLoweringConfigKey for a
// config keys body the JSON matcher cannot see as one: a "key" field whose
// value is a key in any self-lowering section, D19 family or sensitive leaf
// (review finding R-B07: the fallback used to name only the four guard
// sections).
func selfLoweringKeyText() string {
	var alts []string
	for _, list := range [][]string{selfLoweringSections, settingsApprovalPrefixes, sensitiveConfigKeys, sandboxPlacementKeys} {
		for _, p := range list {
			alts = append(alts, regexp.QuoteMeta(p))
		}
	}
	return `(?i)\bkey\\?["']?\s*[:=]\s*\\?["']?\s*(?:` + strings.Join(alts, "|") + `)(?:\.|\\?["'\s,}&]|$)`
}

// SelfLoweringConfigKey reports whether an agent's `observer config set` of
// key is an R-165 self-approval: a guard or security section key, or a D19
// settings family. Exported for the settingsgate drift test.
func SelfLoweringConfigKey(key string) bool { return selfLoweringConfigKey(key) }
