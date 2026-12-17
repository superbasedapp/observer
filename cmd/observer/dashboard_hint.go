package main

// dashboard_hint.go keeps advice text honest about the build (headless plan
// docs/plans/headless-node-and-online-dashboard-parity-2026-12-14.md, phase
// 1; operator rule D-514; the components.SettingsHint pattern): a line that
// tells the person what to do names the CLI step first, and the dashboard's
// page only as an alternative, and only in a build that has the node
// dashboard's pages, so no advice sends anyone to a page this binary does not
// have. A build without the web app (ui.webapp, headless phase 2) serves the
// dashboard's JSON API but no page, so the hints follow webAppInBuild, not
// dashboardInBuild (L-495 part 8). Both are constants, so a package-level
// hint built before init runs is right as well.

// orOnDashboard is " (or on the dashboard's <page>)" in a build with the
// node dashboard's web app and "" in one without it.
func orOnDashboard(page string) string { return orOnDashboardIn(webAppInBuild, page) }

// orOnDashboardIn is orOnDashboard for a build that has the dashboard (in)
// or not.
func orOnDashboardIn(in bool, page string) string {
	if !in {
		return ""
	}
	return " (or on the dashboard's " + page + ")"
}

// onlyWithDashboard is text in a build with the node dashboard's web app and
// "" in one without it, for a clause that only the dashboard's pages make
// true.
func onlyWithDashboard(text string) string {
	if !webAppInBuild {
		return ""
	}
	return text
}
