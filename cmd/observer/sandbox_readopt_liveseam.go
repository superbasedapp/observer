//go:build !sbo_omit_terminals

package main

// sandbox_readopt_liveseam.go is the live-run gate's seam for local
// re-adoption (lane GATES-SBX): a run offered for re-adoption, or held
// while an update waits, counts as a live sandboxed run, so a restart or
// an update defers or asks for it as for any other. nil (no count) unless
// the re-adoption files are compiled.
var liveRunsReadoptCount func() int

// readoptLiveExtra is the count the seam adds.
func readoptLiveExtra() int {
	if f := liveRunsReadoptCount; f != nil {
		return f()
	}
	return 0
}

// sandboxDaemonExitMark runs in the daemon's stop just before its PTYs
// close (R-033): it marks the live re-adoptable container runs so their
// helpers keep the container through the hangup that follows. nil unless
// the re-adoption files are compiled.
var sandboxDaemonExitMark func()

// sandboxDaemonExitMarkers are further daemon-exit markers, one per kind of
// run (the hosted runs a detached keeper holds append theirs,
// terminal_sandbox_hosted_exitmark_linux.go); each is best-effort.
var sandboxDaemonExitMarkers []func()

// markSandboxRunsForDaemonExit calls the seam when it is set, then every
// further marker.
func markSandboxRunsForDaemonExit() {
	if f := sandboxDaemonExitMark; f != nil {
		f()
	}
	for _, f := range sandboxDaemonExitMarkers {
		f()
	}
}
