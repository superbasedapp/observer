package main

import (
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/connectflow"
)

// TestRenewServeConfig: unset is the default, "off" is the switch, a valid
// duration is used, anything else refuses to start.
func TestRenewServeConfig(t *testing.T) {
	for _, c := range []struct {
		raw     string
		idle    time.Duration
		off     bool
		refused bool
	}{
		{"", connectflow.DefaultRenewIdle, false, false},
		{"  ", connectflow.DefaultRenewIdle, false, false},
		{"off", 0, true, false},
		{"168h", 7 * 24 * time.Hour, false, false},
		{"1h", time.Hour, false, false},
		{"2160h", connectflow.MaxRenewIdle, false, false},
		{"2161h", 0, false, true},
		{"30m", 0, false, true},
		{"30d", 0, false, true},
		{"OFF", 0, false, true},
		{"-1h", 0, false, true},
	} {
		idle, off, err := renewServeConfig(func(string) string { return c.raw })
		if idle != c.idle || off != c.off || (err != nil) != c.refused {
			t.Errorf("%q: idle=%v off=%v err=%v", c.raw, idle, off, err)
		}
	}
}
