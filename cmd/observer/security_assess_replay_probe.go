//go:build !sbo_omit_security && !sbo_omit_isolation

package main

import (
	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/secassessreplay"
)

// security_assess_replay_probe.go is the one file of the replay wiring that
// reaches the isolation component's package: it hands the replay's box the
// product's bubblewrap ladder. A build without isolation takes
// security_assess_replay_probe_omit.go, where the box uses its own minimal
// (fail-closed) ladder, so internal/sandbox is linked only by isolation's own
// files.

// replayProbe is the platform ladder the replay's box is given.
func replayProbe() secassessreplay.PlatformProbe { return replayPlatformProbe }

// replayPlatformProbe is the platform ladder the replay's box uses: the
// product's one bubblewrap ladder (internal/sandbox.Probe, the isolation
// component's), over the probes the box hands it. secassessreplay does not
// import that package; this is the seam. A canary failure keeps bubblewrap's
// own stderr, which the ladder reads to name the real cause.
func replayPlatformProbe(t secassessreplay.PlatformTools) secassessreplay.PlatformVerdict {
	canary := func(run func() (string, error)) func() error {
		if run == nil {
			return nil
		}
		return func() error {
			stderr, err := run()
			if err == nil {
				return nil
			}
			return &sandbox.CanaryFailure{Err: err, Stderr: stderr}
		}
	}
	av := sandbox.Probe(sandbox.Env{
		GOOS:      t.GOOS,
		LookBwrap: t.LookBwrap,
		Version:   t.Version,
		Canary:    canary(t.Canary),
		NetCanary: canary(t.NetCanary),
	})
	return secassessreplay.PlatformVerdict{
		Available:           av.Available,
		UnsupportedPlatform: av.Verdict == sandbox.VerdictUnsupportedPlatform,
		Reason:              av.Reason,
		BackendVersion:      av.BackendVersion,
	}
}
