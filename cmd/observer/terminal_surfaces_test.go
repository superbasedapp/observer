package main

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/componentstate"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// TestNoteComponentsNamesTheTerminalsComponent pins v1.49.2 S2: when the
// inert overlay of an inactive terminals component is what turned dashboard
// launch off, the reason the dashboard gives is the component, not the
// switch; every other reason is left as the builder set it.
func TestNoteComponentsNamesTheTerminalsComponent(t *testing.T) {
	off := componentstate.Resolve(config.ComponentsConfig{Distro: "minimal"}, fullNodeIDs())
	on := componentstate.Resolve(config.ComponentsConfig{Distro: "full"}, fullNodeIDs())
	if off.Active("terminals") || !on.Active("terminals") {
		t.Fatalf("fixture: terminals active off=%v on=%v", off.Active("terminals"), on.Active("terminals"))
	}
	cases := []struct {
		name string
		in   dashapi.LaunchOff
		snap componentstate.Snapshot
		want dashapi.LaunchOff
	}{
		{"switch off, component off", dashapi.LaunchOffSwitch, off, dashapi.LaunchOffComponent},
		{"switch off, component on", dashapi.LaunchOffSwitch, on, dashapi.LaunchOffSwitch},
		{"not built keeps its reason", dashapi.LaunchOffNotBuilt, off, dashapi.LaunchOffNotBuilt},
		{"no PTY keeps its reason", dashapi.LaunchOffNoPTY, off, dashapi.LaunchOffNoPTY},
		{"launcher present", dashapi.LaunchOffUnknown, off, dashapi.LaunchOffUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := terminalSurfaces{launchOff: tc.in}
			s.noteComponents(tc.snap)
			if s.launchOff != tc.want {
				t.Errorf("launchOff = %q, want %q", s.launchOff, tc.want)
			}
		})
	}
}
