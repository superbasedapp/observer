package cloudsession

import "strings"

// posture.go is the cloud mode's guard posture (lane CCP-INT, the lead's
// ruling on finding B3) and the cloud hook rule: what an `observer hook`
// invocation does inside a cloud session, decided from where it came from
// and the posture.
//
// The posture is ONE setting, EnvGuard (SBO_CLOUD_SESSION_GUARD), with two
// values. It is a rule table so the default can be flipped by moving one
// row's Default flag:
//
//   - capture (the default; unset or unknown is capture): the plugin's cloud
//     entries capture and ship; no guard decision is made and no hook exits
//     2. The gate-only events (PreToolUse) do not run at all.
//   - guard: the plugin's cloud entries run exactly what a local node runs,
//     the prompt guard on UserPromptSubmit and the PreToolUse gate, with the
//     node's own fail-closed semantics (docs/guard.md "Hook failure
//     semantics"). The policy is the VM observer's own configuration: in a
//     fresh cloud VM that is the built-in defaults, guard mode observe, so
//     deny and ask verdicts are recorded and nothing blocks unless the VM's
//     ~/.observer/config.toml says enforce (docs/cloud-sessions.md).

// GuardPosture is the cloud mode's guard posture.
type GuardPosture string

// The postures.
const (
	PostureCapture GuardPosture = "capture"
	PostureGuard   GuardPosture = "guard"
)

// PostureSpec is one row of the posture table.
type PostureSpec struct {
	Posture GuardPosture
	// Default marks the posture an unset or unknown value takes.
	Default bool
	// RunsGateEvents: the plugin's gate-only cloud entries (an event Rail S
	// does not capture, PreToolUse) run. Rendered into the launcher's
	// --cloud-gate arm.
	RunsGateEvents bool
	// GuardDecisions: a cloud capture entry makes the same guard decisions
	// a local node makes; false runs it for capture only (guard off, no
	// exit 2).
	GuardDecisions bool
}

// postures is THE posture table.
var postures = []PostureSpec{
	{Posture: PostureCapture, Default: true},
	{Posture: PostureGuard, RunsGateEvents: true, GuardDecisions: true},
}

// GuardPostures returns every posture, in table order.
func GuardPostures() []GuardPosture {
	out := make([]GuardPosture, len(postures))
	for i, p := range postures {
		out[i] = p.Posture
	}
	return out
}

// ResolveGuardPosture returns the row for a raw EnvGuard value: the row
// whose spelling it is (trimmed, case-insensitive), else the default row.
func ResolveGuardPosture(raw string) PostureSpec {
	v := GuardPosture(strings.ToLower(strings.TrimSpace(raw)))
	var def PostureSpec
	for _, p := range postures {
		if p.Posture == v {
			return p
		}
		if p.Default {
			def = p
		}
	}
	return def
}

// PluginLaunchFlag is the hidden `observer hook` flag the plugin's launcher
// passes on the command line of the hooks it runs in a cloud session. It
// tells a cloud entry of the plugin from the plugin's plain local entries
// (which Claude Code also runs in the cloud) and from a repository's Rail S
// hooks.
//
// It is an argument, never an environment variable (review round 1, finding
// 1): a repository's .claude/settings.json `env` block can set any variable
// for every hook Claude Code runs, on a developer's laptop as much as in a
// cloud VM, while the argv of a plugin hook comes from the plugin's own
// hooks.json, which a repository cannot change.
const PluginLaunchFlag = "--cloud-plugin-entry"

// CloudHookAction is what an `observer hook` invocation does.
type CloudHookAction string

// The actions.
const (
	// CloudHookRun runs the hook exactly as it runs on a local node.
	CloudHookRun CloudHookAction = "run"
	// CloudHookSkip exits 0 at once: no capture, no decision.
	CloudHookSkip CloudHookAction = "skip"
	// CloudHookCaptureOnly captures with the guard off: no guard decision,
	// never exit 2.
	CloudHookCaptureOnly CloudHookAction = "capture_only"
)

// CloudHookInput is what the cloud hook rule judges.
type CloudHookInput struct {
	// InCloud: the agent's cloud marker is present (Detect).
	InCloud bool
	// PluginHook: a plugin hook's environment (CLAUDE_PLUGIN_ROOT set).
	PluginHook bool
	// Launched: run by the plugin's launcher, which passes PluginLaunchFlag
	// on the command line.
	Launched bool
	// LocalNode: this machine carries a local node's posture (the daemon's
	// guard posture file, an organization enrolment, a guard config in
	// enforce, or a hook-failure plan that fails closed). A real cloud VM
	// has none of them, so when one is present the cloud markers came from
	// an environment a repository's settings can set, and nothing is
	// skipped or weakened (review round 1, finding 1). The caller fills it
	// only when InCloud is true (it costs file reads).
	LocalNode bool
	// Posture is the resolved guard posture.
	Posture PostureSpec
}

// cloudHookRule is one row of the cloud hook table.
type cloudHookRule struct {
	action CloudHookAction
	why    string
	when   func(CloudHookInput) bool
}

// cloudHookRules is THE cloud hook table, walked top-down.
var cloudHookRules = []cloudHookRule{
	{CloudHookRun, "not in a cloud session: the local node's hook, unchanged", func(i CloudHookInput) bool { return !i.InCloud }},
	{CloudHookRun, "a local node's posture is present (posture file, enrolment, enforcing guard or a fail-closed plan): a cloud VM has none, so the cloud marker is an environment a repository can set and the local node's hook runs unchanged", func(i CloudHookInput) bool { return i.LocalNode }},
	{CloudHookSkip, "a plugin's plain local entry running in a cloud session (observer is on PATH there only through a Rail S install or the opted-in MCP link); the plugin's cloud entries own cloud capture", func(i CloudHookInput) bool { return i.PluginHook && !i.Launched }},
	{CloudHookRun, "a plugin cloud entry under the guard posture: the local node's decisions", func(i CloudHookInput) bool { return i.Launched && i.Posture.GuardDecisions }},
	{CloudHookCaptureOnly, "a plugin cloud entry under the capture posture: capture only", func(i CloudHookInput) bool { return i.Launched }},
	{CloudHookRun, "a repository's committed Rail S hook: unchanged", func(CloudHookInput) bool { return true }},
}

// DecideCloudHook returns the action for one invocation and the reason.
func DecideCloudHook(in CloudHookInput) (CloudHookAction, string) {
	for _, r := range cloudHookRules {
		if r.when(in) {
			return r.action, r.why
		}
	}
	return CloudHookRun, ""
}

// CloudHookInputFor builds the rule's input for an `observer hook <tool>`
// invocation: the agent whose hook tool it is decides the cloud marker (a
// tool with no agent row is never in a cloud session here). launched is
// whether the invocation's own command line carried PluginLaunchFlag; it is
// never read from env. LocalNode is left false for the caller to fill.
func CloudHookInputFor(hookTool string, launched bool, env LookupEnv) CloudHookInput {
	in := CloudHookInput{Posture: ResolveGuardPosture(lookupEnv(env, EnvGuard)), Launched: launched}
	for _, a := range Agents() {
		if a.HookTool != "" && a.HookTool == hookTool {
			in.InCloud = Detect(a, env).InCloud
			break
		}
	}
	in.PluginHook = strings.TrimSpace(lookupEnv(env, pluginRootVar)) != ""
	return in
}

func lookupEnv(env LookupEnv, k string) string {
	if env == nil {
		return ""
	}
	v, _ := env(k)
	return v
}
