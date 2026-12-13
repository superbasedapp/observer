package dashapi

// LaunchOff is why a dashboard has no embedded-terminal launcher
// (Options.LaunchManager nil), a closed vocabulary cmd sets and the
// dashboard words (v1.49.2 S2). The zero value is "not known".
type LaunchOff string

// The reasons a launcher is missing.
const (
	// LaunchOffUnknown: nothing is known; the refusal names the daemon's
	// dashboard.
	LaunchOffUnknown LaunchOff = ""
	// LaunchOffSwitch: dashboard launch is turned off in the config.
	LaunchOffSwitch LaunchOff = "switch"
	// LaunchOffComponent: the terminals component is not selected.
	LaunchOffComponent LaunchOff = "component"
	// LaunchOffNotBuilt: this build does not include the terminals
	// component.
	LaunchOffNotBuilt LaunchOff = "not_built"
	// LaunchOffNoPTY: the platform has no PTY backend.
	LaunchOffNoPTY LaunchOff = "no_pty"
)
