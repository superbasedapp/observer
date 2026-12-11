package config

import (
	"strings"
	"testing"
)

func TestTerminalSandboxAppsDefaultsAndBounds(t *testing.T) {
	t.Parallel()
	d := Default().Terminal.Sandbox.Apps
	if d.EffectiveTimeoutSeconds() != 900 || d.EffectiveMaxLifetimeSeconds() != 86400 {
		t.Fatalf("lifetime defaults %+v", d)
	}
	if b, r, m := d.EffectiveLimits(); b != 2 || r != 30 || m != 240 {
		t.Fatalf("limits %d %d %d", b, r, m)
	}
	if b, _, _ := (TerminalSandboxAppsConfig{}).EffectiveLimits(); b != 2 {
		t.Fatal("zero reads as the default")
	}
	if err := validateTerminalSandboxApps(d); err != nil {
		t.Fatal(err)
	}
	if (TerminalSandboxAppsConfig{TimeoutSeconds: 3600, MaxLifetimeSeconds: 0}).EffectiveMaxLifetimeSeconds() != 86400 {
		t.Fatal("max default")
	}
	cases := map[string]TerminalSandboxAppsConfig{
		"timeout_seconds":                      {TimeoutSeconds: 10},
		"max_lifetime_seconds must be at most": {MaxLifetimeSeconds: 31 * 86400},
		"at least timeout_seconds":             {TimeoutSeconds: 3600, MaxLifetimeSeconds: 600},
		"boxes_at_once":                        {BoxesAtOnce: -1},
		"runs_per_minute":                      {RunsPerMinute: 100000},
		"box_minutes_per_day":                  {BoxMinutesPerDay: -5},
		"backend":                              {Backend: "a b"},
	}
	for want, c := range cases {
		err := validateTerminalSandboxApps(c)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}
