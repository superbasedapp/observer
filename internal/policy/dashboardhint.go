package policy

import "sync/atomic"

// dashboardhint.go keeps the rules' advice honest about the build (headless
// plan docs/plans/headless-node-and-online-dashboard-parity-2026-12-14.md,
// phase 1; operator rule D-514; the components.SettingsHint pattern): in a
// binary that carries the node dashboard an advice line names the
// dashboard's place first and keeps its CLI twin (the cli-parity rule,
// TestCLIParityL4AdviceNamesTheDashboard), and in one without it the line
// names the CLI step alone, so no deny text sends a person to a page this
// binary does not have. The package
// cannot see the build itself (it imports no component registry), so the
// binary says so: cmd/observer's build without the dashboard calls
// SetDashboardInBuild(false) from init. The rule tables are built when an
// engine or the catalog is first made, after every init, so they read it.

// dashboardAbsent is true in a binary built without the node dashboard.
var dashboardAbsent atomic.Bool

// SetDashboardInBuild records whether this binary carries the node
// dashboard (true, the default, unless a build without it says otherwise).
func SetDashboardInBuild(in bool) { dashboardAbsent.Store(!in) }

// DashboardInBuild reports what SetDashboardInBuild recorded: whether the
// node dashboard's pages exist in this binary, so a text may name them. The
// guard's block lines read it too (internal/guard approvalpointer.go).
func DashboardInBuild() bool { return !dashboardAbsent.Load() }

// onlyWithDashboard is text while the binary carries the node dashboard and
// "" when it does not, for a clause only the dashboard makes true.
func onlyWithDashboard(text string) string {
	if !DashboardInBuild() {
		return ""
	}
	return text
}

// dashboardPlace is "Observer dashboard <page>; " while the binary carries
// the node dashboard and "" when it does not, for an advice line that names
// the page beside the config key, "(<place>a [guard.x] key)", so a build
// without the dashboard names the key alone.
func dashboardPlace(page string) string {
	return onlyWithDashboard("Observer dashboard " + page + "; ")
}

// withDashboard is with while the binary carries the node dashboard and
// without when it does not, for an advice line whose two forms differ in
// more than one clause.
func withDashboard(with, without string) string {
	if !DashboardInBuild() {
		return without
	}
	return with
}
