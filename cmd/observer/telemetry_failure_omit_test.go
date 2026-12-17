//go:build sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"net/http"
	"testing"
)

// TestTelemetryRoutesWithoutTheCloudLane pins GATE-FIX-C in a build with no
// cloud lane: the own-data routes answer 501 not_in_build.
func TestTelemetryRoutesWithoutTheCloudLane(t *testing.T) {
	switchHome(t, "tier = \"baseline\"\nenabled = true\n")
	routes := telemetryDashboardRoutes(nil)
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/telemetry/data", ""},
		{http.MethodPost, "/api/telemetry/delete", `{"confirm":true}`},
	} {
		status, body := callTelemetryRoute(t, routes, tc.method, tc.path, "application/json", tc.body)
		if status != http.StatusNotImplemented || body["code"] != "not_in_build" {
			t.Errorf("%s %s = %d %v, want 501 not_in_build", tc.method, tc.path, status, body)
		}
	}
}
