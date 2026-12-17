//go:build !sbo_omit_telemetry

package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestTelemetryNoticeSaysWhereWhenTheEndpointIsRefused pins review N3
// (v1.49.2): when the config file's endpoint is refused, nothing is in force
// and the notice's "Where:" line said nothing. It now carries the refusal.
func TestTelemetryNoticeSaysWhereWhenTheEndpointIsRefused(t *testing.T) {
	t.Setenv(config.TelemetryEndpointEnv, "")
	cfg := config.Config{}
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "obs.db")
	cfg.Telemetry.BatchIntervalSeconds = 900

	cfg.Telemetry.Endpoint = "https://telemetry.example.test"
	if got := telemetryNoticeText(cfg); !strings.Contains(got, "Where: https://telemetry.example.test, identified") {
		t.Fatalf("notice with a good endpoint does not name it:\n%s", got)
	}

	cfg.Telemetry.Endpoint = "ftp://telemetry.example.test"
	ep := cfg.Telemetry.ResolveEndpoint()
	if ep.URL != "" || ep.Warning == "" {
		t.Fatalf("setup: the endpoint was not refused: %+v", ep)
	}
	got := telemetryNoticeText(cfg)
	if strings.Contains(got, "Where: ,") {
		t.Errorf("the Where line is empty:\n%s", got)
	}
	if !strings.Contains(got, "Where: no server yet ("+ep.Warning+")") {
		t.Errorf("the Where line does not carry the refusal %q:\n%s", ep.Warning, got)
	}
}
