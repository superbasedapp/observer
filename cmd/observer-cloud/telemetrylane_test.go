package main

import "testing"

func TestTelemetryLaneConfig(t *testing.T) {
	for v, want := range map[string]bool{"": false, "0": false, "1": true, "\t1\n": true} {
		got, err := telemetryLaneConfig(func(string) string { return v })
		if err != nil || got != want {
			t.Errorf("%q = %v, %v; want %v", v, got, err, want)
		}
	}
	for _, v := range []string{"on", "true", "yes", "2"} {
		if _, err := telemetryLaneConfig(func(string) string { return v }); err == nil {
			t.Errorf("%q accepted", v)
		}
		if telemetryLaneOn(func(string) string { return v }) {
			t.Errorf("operator verb read %q as on", v)
		}
	}
}

func TestTelemetryMaxTierConfig(t *testing.T) {
	for v, want := range map[string]string{"": "baseline", "deep": "deep", "usage": "baseline", "off": "off"} {
		got, err := telemetryMaxTierConfig(func(string) string { return v })
		if err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", v, got, err, want)
		}
	}
	if _, err := telemetryMaxTierConfig(func(string) string { return "max" }); err == nil {
		t.Error("unknown tier accepted")
	}
}
