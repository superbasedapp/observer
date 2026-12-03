//go:build !sbo_omit_ui_dashboard

package main

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/intelligence/dashboard"
)

// TestAppsPendingAppsOnlyMatchesDashboard pins the CLI's copy of the
// pending name to the dashboard's (appscmd.go is in every edition, the
// dashboard is not).
func TestAppsPendingAppsOnlyMatchesDashboard(t *testing.T) {
	if appsPendingAppsOnly != dashboard.AppsPendingAppsOnly {
		t.Fatalf("CLI %q != dashboard %q", appsPendingAppsOnly, dashboard.AppsPendingAppsOnly)
	}
}
