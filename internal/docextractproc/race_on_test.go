//go:build race

package docextractproc

// raceChildEnv is what a test adds to a child's (otherwise empty)
// environment in the race build. A race-built process that exits with
// status 0 sleeps atexit_sleep_ms (default 1000 ms) in the race runtime's
// finaliser before it exits, so every successful child read of the race
// test binary cost 1.01 s on the v1.49.0 gate box (TestSpawnCost) against
// about 2 ms without the detector. Production binaries are never race
// builds; this only keeps the measured cost the spawn's, not the detector's
// sleep.
var raceChildEnv = []string{"GORACE=atexit_sleep_ms=0"}
