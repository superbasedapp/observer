package main

import (
	"fmt"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// dashboard_served.go answers, for a CLI process, whether a local dashboard
// serves this machine's loopback API (headless plan phase 0). A surface that
// would hand someone a dashboard address (the SDK discovery body's admission
// check, today) asks here first and says "no dashboard" instead of naming an
// address nothing answers.

// noDashboardRule is one row of the ordered no-dashboard table: when applies
// is true, no local dashboard serves cfg's database, for the reason given.
type noDashboardRule struct {
	applies func(cfg config.Config) (string, bool)
}

// noDashboardRules is walked top-down; the first row that applies decides.
// No row applying means a dashboard serves, or would once the daemon starts:
// a stopped daemon of a build and selection with the dashboard is not
// headless.
var noDashboardRules = []noDashboardRule{
	// The build has no dashboard (-tags sbo_omit_ui_dashboard).
	{func(config.Config) (string, bool) {
		note := dashboardNotInBuildNote()
		return note, note != ""
	}},
	// The selection turned it off: `observer start` then runs headless.
	{func(cfg config.Config) (string, bool) {
		return "the local dashboard (ui.dashboard) is not active in this machine's component selection",
			!componentSnapshotForConfig(cfg).Active("ui.dashboard")
	}},
	// A daemon runs on this database but recorded no dashboard address,
	// and no standalone `observer dashboard` serves it either.
	{func(cfg config.Config) (string, bool) {
		pid, headless := headlessDaemonFor(cfg.Observer.DBPath)
		return fmt.Sprintf("the running daemon (pid %d) serves no dashboard (it was started with --no-dashboard)", pid), headless
	}},
}

// headlessDaemonFor reports the pid of a daemon that runs on the database at
// dbPath while no dashboard address is recorded beside it by a live process
// (the daemon's dashboard-listen.json, or a standalone `observer dashboard`
// record). A package seam so tests need no second daemon.
var headlessDaemonFor = func(dbPath string) (int, bool) {
	lock, live := liveDaemonFor(dbPath)
	if !live || len(liveDashboardListenAddrs(dbPath, oneShotProcessAlive)) > 0 {
		return 0, false
	}
	return lock.PID, true
}

// noLocalDashboardReason says why no local dashboard serves cfg's database,
// "" when one does or would.
func noLocalDashboardReason(cfg config.Config) string {
	for _, r := range noDashboardRules {
		if why, ok := r.applies(cfg); ok {
			return why
		}
	}
	return ""
}

// sdkDiscoveryDashboardBase is the dashboard base the SDK discovery body's
// admission address is built on: "" when no local dashboard serves this
// machine, which the body then reports as sdkcredsvc.NoDashboardAdmission.
func sdkDiscoveryDashboardBase(cfg config.Config) string {
	if noLocalDashboardReason(cfg) != "" {
		return ""
	}
	return "http://" + dashboardLoopbackAddr(cfg)
}
