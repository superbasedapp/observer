//go:build !sbo_omit_telemetry

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestTelemetryFailureStatus pins GATE-FIX-C: a lane this build does not
// have answers 501 not_in_build, never 502 (which reads as the telemetry
// server failing); the local refusals stay 409 and a server failure 502.
func TestTelemetryFailureStatus(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
		code string
	}{
		{"no lane in this build", fmt.Errorf("read: %w", errNoCloudTelemetryLane), http.StatusNotImplemented, "not_in_build"},
		{"nothing held", errTelemetryNothingHeld, http.StatusConflict, "nothing_held"},
		{"kill switch", errTelemetryKillSwitch, http.StatusConflict, "kill_switch"},
		{"server failure", errors.New("http 500"), http.StatusBadGateway, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			telemetryOwnError(rec, tc.err)
			var body map[string]string
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if rec.Code != tc.want || body["code"] != tc.code {
				t.Fatalf("status %d code %q, want %d %q", rec.Code, body["code"], tc.want, tc.code)
			}
		})
	}
}
