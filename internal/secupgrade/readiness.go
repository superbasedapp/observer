package secupgrade

import "sort"

// Readiness codes say why this machine cannot run a trial or a lookup now.
// The dashboard maps each to the place that fixes it (its no-dead-ends
// table, web/src/lib/codeSecurityFixes.ts); a new code needs a row there.
const (
	NotReadyNotLinux       = "not_linux"
	NotReadySandboxOff     = "sandbox_off"
	NotReadyNoBwrap        = "no_bwrap"
	NotReadySandbox        = "sandbox_unavailable"
	NotReadyEgressClosed   = "egress_closed"
	NotReadyEgressRules    = "egress_rules_unreadable"
	NotReadyNoRegistryHost = "no_registry_host"
	NotReadyToolMissing    = "tool_missing"
	NotReadyBusy           = "busy"
)

var readinessCodes = map[string]bool{
	NotReadyNotLinux: true, NotReadySandboxOff: true, NotReadyNoBwrap: true,
	NotReadySandbox: true, NotReadyEgressClosed: true, NotReadyEgressRules: true,
	NotReadyNoRegistryHost: true, NotReadyToolMissing: true, NotReadyBusy: true,
}

// ReadinessCodes lists every readiness code, sorted.
func ReadinessCodes() []string {
	out := make([]string, 0, len(readinessCodes))
	for c := range readinessCodes {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// Tools lists every program a trial's steps can need on PATH (the manager
// table's tool column), sorted and once each. A tool_missing line names one
// of them, and the dashboard links each to its own install page.
func Tools() []string {
	seen := map[string]bool{}
	out := []string{}
	for _, r := range managerRows {
		if r.tool != "" && !seen[r.tool] {
			seen[r.tool] = true
			out = append(out, r.tool)
		}
	}
	sort.Strings(out)
	return out
}
