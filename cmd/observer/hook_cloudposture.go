package main

import (
	"sync/atomic"

	"github.com/marmutapp/superbased-observer/internal/cloudsession"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/guardposture"
	"github.com/marmutapp/superbased-observer/internal/hookctx"
)

// hook_cloudposture.go applies the cloud hook rule (internal/cloudsession
// posture.go, lane CCP-INT findings B1 and B3) to an `observer hook`
// invocation:
//
//   - skip: a plain local entry of the superbased plugin running inside a
//     Claude Code cloud session (observer is on PATH there only through a
//     Rail S install or the plugin's opted-in MCP link). The plugin's cloud
//     entries own capture and decisions there, so it exits 0 at once.
//   - capture_only: a plugin cloud entry under the default capture posture
//     (SBO_CLOUD_SESSION_GUARD unset, capture or unknown). The invocation
//     captures exactly as usual with the guard OFF for its config, so no
//     guard decision is made and it never exits 2.
//   - run: everything else, unchanged (a local machine, a repository's Rail S
//     hooks, a plugin cloud entry under the guard posture).
//
// Off a cloud session the rule is always run, so a developer machine is
// unaffected by the variable.
//
// Review round 1, finding 1: the cloud marker (CLAUDE_CODE_REMOTE) is an
// environment variable, and a repository's .claude/settings.json can set it
// on a laptop. So (a) a machine that carries a local node's posture (the
// daemon's guard posture file, an organization enrolment, a guard config in
// enforce, a hook-failure plan that fails closed) is never skipped or
// weakened, whatever the environment says: a real cloud VM has none of them;
// and (b) "launched by the plugin's cloud launcher" is the hidden
// --cloud-plugin-entry flag on the command line, which only the plugin's own
// hooks.json can put there, never an environment variable.

// hookCloudPluginEntry is the hidden --cloud-plugin-entry flag of the
// current `observer hook` command (newHookCmd sets it on every run).
var hookCloudPluginEntry atomic.Bool

// hookCloudCaptureOnly is set for an invocation the rule runs for capture
// only; loadGateConfig turns the guard off in the config it loads. Reset per
// invocation (resetHookInvocationState).
var hookCloudCaptureOnly atomic.Bool

// hookCloudEnv is the cloud rule's environment lookup, read through the hook
// context seam (internal/hookctx; the hook-context inventory forbids a direct
// os.LookupEnv on the event path). runHookInvocation takes hookctx.Process()
// before the invocation's own context is set, so it is the host's own
// environment, exactly as boxHookRelay's redial switch reads it; the rule
// itself then runs under the invocation's deadline and panic guard. A set-but-empty variable counts as unset, which is how every
// cloudsession reader already treats an empty value (envHolds, lookupEnv,
// validVendorRef), so the rule's answer is the one os.LookupEnv gave.
func hookCloudEnv(c *hookctx.Context) cloudsession.LookupEnv {
	return func(name string) (string, bool) {
		v := c.Getenv(name)
		return v, v != ""
	}
}

// applyCloudHookRule decides the invocation's cloud action; skip reports
// that the invocation must end at once (exit 0). launched is the command
// line's --cloud-plugin-entry; localNode answers whether a local node's
// posture is present, and is asked only when the environment claims a cloud
// session. A nil env reads through the hook context seam (hookCloudEnv).
func applyCloudHookRule(tool string, env cloudsession.LookupEnv, launched bool, localNode func() bool) (skip bool) {
	if env == nil {
		env = hookCloudEnv(hookctx.Process())
	}
	in := cloudsession.CloudHookInputFor(tool, launched, env)
	if in.InCloud && localNode != nil {
		in.LocalNode = localNode()
	}
	action, _ := cloudsession.DecideCloudHook(in)
	hookCloudCaptureOnly.Store(action == cloudsession.CloudHookCaptureOnly)
	return action == cloudsession.CloudHookSkip
}

// hookLocalNodePosture reports whether this machine carries a local node's
// posture, in increasing cost: the daemon's guard posture file beside the
// config; then, only when a config file exists, an organization enrolment
// or a guard in enforce in it, and a hook-failure plan for this event that
// fails closed. A config that cannot be resolved or read counts as present
// (fail safe: never skip on a machine whose posture is unknown).
//
// planFailsClosed answers the last question: runHookInvocation passes the
// invocation's own plan, settled against the posture on demand under the
// watchdog's deadline and the panic guard (settleHookFailurePlan publishes
// its interim plan first, T-381), the same answer resolveHookFailurePlan
// derives, computed once for the whole invocation.
//
// The built-in defaults alone are not a local node: a fresh cloud VM runs
// on them (the launcher creates no config file), and their prompt gate
// already fails closed, so counting them would make the capture posture
// (operator ruling L-436: off by default) unreachable in every VM.
func hookLocalNodePosture(configPath string, planFailsClosed func() bool) bool {
	resolved, err := config.ResolveGlobalPath(configPath)
	if err != nil {
		return true
	}
	if fileExists(guardposture.PosturePath(resolved)) {
		return true
	}
	if !fileExists(resolved) {
		// An explicit --config is a hook a node registered (the plugin's
		// entries never pass one), even when its file has gone missing.
		return configPath != ""
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
	if err != nil {
		return true
	}
	if setupOrgEnrolled(cfg) {
		return true
	}
	if cfg.Guard.Enabled && cfg.Guard.Mode == "enforce" {
		return true
	}
	return planFailsClosed()
}

// cloudCaptureOnlyConfig is the config a capture-only invocation runs with:
// the guard off (no verdict, no block, no ask), everything else as loaded.
// The rule only picks capture_only where no local node's posture is
// present (hookLocalNodePosture, finding 1), so an org-enforced or
// locally enforced guard is never turned off here.
func cloudCaptureOnlyConfig(cfg config.Config) config.Config {
	if hookCloudCaptureOnly.Load() {
		cfg.Guard.Enabled = false
		cfg.Guard.Mode = "off"
	}
	return cfg
}
