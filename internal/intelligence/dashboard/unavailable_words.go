package dashboard

import "github.com/marmutapp/superbased-observer/internal/dashapi"

// The "this dashboard cannot do that" refusals. A dashboard process that is
// not the daemon (`observer dashboard`, or a daemon started without a seam)
// answers routes it has no service for with one sentence shape: what is
// unavailable, why this dashboard cannot do it, and the dashboard to open
// instead. It never names a command, flag or config key (the copy rule of
// docs/app-design-system.md; the security module's launch, fix launch and
// stop refusals are this file's noLauncherWords, and its box and LLM red team
// sentences end the same way). The web keeps the closing sentence in
// web/src/lib/daemonDashboard.ts, pinned equal to openDaemonDashboard by
// its test (v1.49.2).

// openDaemonDashboard ends every refusal of this shape.
const openDaemonDashboard = "Open the dashboard the Observer daemon serves."

// unavailableHereWords is the refusal of what on this dashboard: "<what>
// unavailable - this dashboard <why>. Open the dashboard the Observer daemon
// serves." why is a verb phrase ("runs without the install record").
func unavailableHereWords(what, why string) string {
	return what + " unavailable - this dashboard " + why + ". " + openDaemonDashboard
}

// launchOffWhy is why a launcher is missing, in the words a person reads,
// one row per dashapi.LaunchOff the process reported (v1.49.2 S2). The
// daemon builds its launcher from the same config and build as
// `observer dashboard`, so "open the daemon's dashboard" is false for every
// one of these: the refusal names the cause and where to change it instead.
var launchOffWhy = map[dashapi.LaunchOff]string{
	dashapi.LaunchOffSwitch: "dashboard launch is off on this machine. " +
		"Turn it on in Settings > Session attach (More settings); it takes effect after a restart",
	dashapi.LaunchOffComponent: "it needs the Terminals component, which is off on this machine. " +
		"Turn it on in Settings > Components",
	dashapi.LaunchOffNotBuilt: "this build of Observer does not include terminals",
	dashapi.LaunchOffNoPTY:    "this machine has no terminal backend the dashboard can use",
}

// launcherRefusal is the refusal of what on a dashboard whose launcher is
// missing. A process that reported why (dashapi.Options.LaunchOff) gets that
// reason; one that did not keeps the unavailableHereWords shape with why.
func (s *Server) launcherRefusal(what, why string) string {
	if s.opts.LaunchManager == nil {
		if r, ok := launchOffWhy[s.opts.LaunchOff]; ok {
			return what + " unavailable - " + r + "."
		}
	}
	return unavailableHereWords(what, why)
}

// noLauncherWords is the plain-text 503 of a terminal launch on a dashboard
// with no embedded-terminal launcher.
func (s *Server) noLauncherWords(verb string) string {
	return s.launcherRefusal(verb, "runs without the embedded-terminal launcher")
}
