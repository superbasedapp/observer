//go:build !sbo_omit_terminals

package main

import (
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/integration"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// launch_commands_pin_test.go pins guard rule R-168's CLI table against the
// command tree (lane cli-2 fixes-1, audit H1). Every command whose words say
// it starts something (its Short begins "Launch", or its last word is a
// start verb) must be either a launch command R-168 asks about, or listed in
// notALaunch with the reason it starts no agent. A new launch verb fails
// here until R-168 (internal/policy/rules_agentlaunch.go) has a row.

// launchCommandSamples are the launch commands beside the registry's
// launcher verbs, each with an argument line R-168 must ask about.
var launchCommandSamples = map[string]string{
	"launch":        "launch claude --detach",
	"ide":           "ide cursor",
	"benchmark run": "benchmark run spec.toml --confirm-spend",
	// The cloud-agents line's customer-worker run (fold, P-230).
	"cloud-session worker run": "cloud-session worker run --env github-actions -- claude",
	// The assessments' fix verb (T10b): the CLI form of the fix route.
	"security assess fix": "security assess fix 3fa9c2d17b0e4a56 --item T-1 --prompt-sha256 ab --yes",
	// The dashboard verbs of R-168's launch routes (T10b): the guard reads them as
	// the curl line they send (policy.observerRouteVerbs), the same ask.
	"session launch":      "session launch s1",
	"session resume":      "session resume s1",
	"security fix launch": "security fix launch --finding f1 --tool claude-code --yes",
}

// startWords are command names that may start something.
var startWords = map[string]bool{
	"launch": true, "run": true, "start": true, "restore": true, "resume": true, "adopt": true,
	"readopt": true, "spawn": true, "open": true, "confirm": true, "drive": true, "exec": true, "serve": true,
}

// notALaunch are the start-worded commands that start no agent.
var notALaunch = map[string]string{
	"run":                   "runs a command through the shell filter, as the shell itself would: no Observer launch path, the same-user residual of LAUNCH-2",
	"eval run":              "scores a dataset; starts no agent",
	"obs eval run":          "scores a dataset; starts no agent",
	"security scanners run": "runs a configured scanner",
	"proxy start":           "starts the API proxy",
	"service start":         "starts the observer service",
	"start":                 "starts the observer daemon",
	"experiment start":      "starts a compression experiment",
	"setup launch":          "starts the observer daemon",
	"shell-wrap launch-env": "prints a routing environment",
	"sandbox readopt":       "re-attaches a run already running; starts none",
	"sandbox hosted adopt":  "re-attaches a hosted box already running; starts none",
	"sandbox restore":       "restarts a checkpointed run: R-165's (the readopt rows), which denies it under enforce",
	"sandbox setup run":     "runs one sandbox setup step the person approves; starts no agent (R-165's setup verb rows, lane guard)",
	"sandbox open":          "opens the SandHold portal in the browser, signed in; starts no agent (R-165's sandbox open verb row denies it to agents)",
	"terminals confirm":     "confirms a held launch: R-165's (an agent may not confirm its own launch)",
	"serve":                 "the MCP server an AI tool spawns",
	"relay serve":           "the route relay",
	"mcp relay":             "an MCP stdio relay the AI client spawns",
	"mcp-relay wrap":        "an MCP stdio relay the AI client spawns",
	"mcp-relay restore":     "restores client MCP configs",
	// The cloud-agents line (fold, P-230).
	"cloud-session worker start":        "starts a background API proxy and hands the route to later steps; the vendor starts the agent",
	"cloud-session worker serve":        "the background proxy process `worker start` spawns; starts no agent",
	"cloud-session otel-receiver serve": "serves the loopback OTLP receiver in the foreground; starts no agent",
	// The dashboard verbs (T10b) whose names are start words and whose routes start no agent.
	"config backup restore":       "swaps config.toml with its backup; starts no agent (R-165's: policy.observerRouteVerbs reads it as the route it sends)",
	"guard policy backup restore": "swaps the guard policy file with its backup; starts no agent (R-165's: policy.observerRouteVerbs)",
	"security dast run":           "runs the local DAST check against the developer's own URL; starts no agent (R-165's dast rows)",
	"security triage run":         "sends findings to the configured model endpoint; starts no agent (R-165's sorting card routes)",
	"security surface run":        "checks the web hosts of a domain the person proved they own; starts no agent (R-165's surface rows)",
	"security scan reach run":     "runs the Go source reachability check on a project; starts no agent (R-165's: policy.observerRouteVerbs)",
	"remote tailscale serve":      "publishes the remote-access port through tailscale serve; starts no agent",
	"update terminal open":        "opens a setup terminal running the update command the page shows; starts no agent",
}

// TestEveryLaunchCommandAsks is the pin.
func TestEveryLaunchCommandAsks(t *testing.T) {
	var verbs []string
	for _, tool := range integration.Tools() {
		if c, ok := integration.For(tool); ok && c.Handoff.Launch != nil && c.Handoff.Launch.Subcommand != "" {
			verbs = append(verbs, c.Handoff.Launch.Subcommand)
		}
	}
	isVerb := map[string]bool{}
	for _, v := range verbs {
		isVerb[v] = true
	}
	e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u", LaunchVerbs: verbs, LaunchVerbAliases: registryLaunchVerbAliases()})
	if err != nil {
		t.Fatal(err)
	}
	asks := func(line string) bool {
		v := e.Evaluate(policy.Event{Kind: policy.KindShellExec, Target: "observer " + line, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
		return v.RuleID == "R-168" && v.Decision == policy.DecisionAsk
	}
	seen := map[string]bool{}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		path := strings.TrimPrefix(strings.TrimPrefix(c.CommandPath(), "observer"), " ")
		path = strings.TrimPrefix(path, "observer ") // the deprecated alias group
		for _, sub := range c.Commands() {
			walk(sub)
		}
		if path == "" || seen[path] {
			return
		}
		seen[path] = true
		words := strings.Fields(path)
		last := words[len(words)-1]
		switch {
		case len(words) == 1 && isVerb[path]:
			if !asks(path) {
				t.Errorf("launcher verb %q is not asked about by R-168", path)
			}
			return
		case launchCommandSamples[path] != "":
			if !asks(launchCommandSamples[path]) {
				t.Errorf("launch command %q (sample %q) is not asked about by R-168", path, launchCommandSamples[path])
			}
			return
		}
		if !strings.HasPrefix(c.Short, "Launch") && !startWords[last] {
			return
		}
		if words[0] == "org-console" {
			// The org console's verbs are HTTP calls to the org server (a "run" is
			// the route's own name for a POST on one item); none starts an agent
			// on this machine. Its writes are R-165's (TestRemoteConsoleWritesAreGuarded).
			return
		}
		if _, ok := notALaunch[path]; !ok {
			t.Errorf("command %q may start something (%q): add it to R-168 and launchCommandSamples, or to notALaunch with the reason it starts no agent", path, c.Short)
		}
	}
	walk(newRootCmd())
	if len(seen) < 300 {
		t.Fatalf("only %d commands walked; the pin would be vacuous", len(seen))
	}
	var stale []string
	for p := range launchCommandSamples {
		if !seen[p] && !verbCompiledOut(p) {
			stale = append(stale, p)
		}
	}
	for p := range notALaunch {
		if !seen[p] && !verbCompiledOut(p) {
			stale = append(stale, p)
		}
	}
	sort.Strings(stale)
	for _, p := range stale {
		t.Errorf("pinned command %q no longer exists; drop its row", p)
	}
}
