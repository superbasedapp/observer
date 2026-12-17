//go:build !sbo_omit_ui_dashboard

package main

import (
	"strings"
	"testing"
)

// dashboard_help_test.go tests dashboard.go's help text, so it builds where
// dashboard.go does: a build without the node dashboard
// (sbo_omit_ui_dashboard) has no `observer dashboard` verb to describe.

// TestDashboardHelpFollowsTheWebApp pins L-495 part 8: `observer dashboard
// --help` names pages only in a build with the web app.
func TestDashboardHelpFollowsTheWebApp(t *testing.T) {
	with, without := dashboardCmdLong(true), dashboardCmdLong(false)
	if !strings.Contains(with, "Overview, Sessions") {
		t.Errorf("with the web app the help lists the pages:\n%s", with)
	}
	for _, page := range []string{"Overview", "Sessions", "Settings", "every page"} {
		if strings.Contains(without, page) {
			t.Errorf("without the web app the help names %q:\n%s", page, without)
		}
	}
	if !strings.Contains(without, "no web app") || !strings.Contains(without, "/api/*") {
		t.Errorf("without the web app the help says what it serves:\n%s", without)
	}
	if got := newDashboardCmd().Long; got != dashboardCmdLong(webAppInBuild) {
		t.Errorf("the command's help is not the one for this build")
	}
}
