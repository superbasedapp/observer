//go:build !sbo_omit_security && !sbo_omit_isolation

package main

import (
	"errors"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassessreplay"
)

// TestReplayPlatformProbe: the replay box's platform ladder is the product's
// bubblewrap ladder, so each rung maps to the plain verdict the replay shows
// (the box reports "this machine is not Linux" apart from "bubblewrap cannot
// make a private network") and the version it reads is kept for the overlay
// choice. One row per rung.
func TestReplayPlatformProbe(t *testing.T) {
	ok := func() (string, error) { return "", nil }
	bad := func() (string, error) {
		return "bwrap: setting up uid map: Permission denied", errors.New("exit status 1")
	}
	found := func() (string, error) { return "/usr/bin/bwrap", nil }
	version := func() (string, error) { return "bubblewrap 0.11.0\n", nil }
	for _, c := range []struct {
		name        string
		tools       secassessreplay.PlatformTools
		available   bool
		unsupported bool
		reason      bool
		version     string
	}{
		{"every rung clears", secassessreplay.PlatformTools{GOOS: "linux", LookBwrap: found, Version: version, Canary: ok, NetCanary: ok}, true, false, false, "0.11.0"},
		{"not linux", secassessreplay.PlatformTools{GOOS: "windows", LookBwrap: found, Version: version, Canary: ok, NetCanary: ok}, false, true, true, ""},
		{"no bubblewrap", secassessreplay.PlatformTools{GOOS: "linux", LookBwrap: func() (string, error) { return "", errors.New("not found") }, Version: version, Canary: ok, NetCanary: ok}, false, false, true, ""},
		{"too old", secassessreplay.PlatformTools{GOOS: "linux", LookBwrap: found, Version: func() (string, error) { return "bubblewrap 0.3.1", nil }, Canary: ok, NetCanary: ok}, false, false, true, "0.3.1"},
		{"user namespaces denied", secassessreplay.PlatformTools{GOOS: "linux", LookBwrap: found, Version: version, Canary: bad, NetCanary: ok}, false, false, true, "0.11.0"},
		{"no private network", secassessreplay.PlatformTools{GOOS: "linux", LookBwrap: found, Version: version, Canary: ok, NetCanary: bad}, false, false, true, "0.11.0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := replayPlatformProbe(c.tools)
			if v.Available != c.available || v.UnsupportedPlatform != c.unsupported || (v.Reason != "") != c.reason || v.BackendVersion != c.version {
				t.Fatalf("verdict = %+v, want available=%v unsupported=%v reason=%v version=%q", v, c.available, c.unsupported, c.reason, c.version)
			}
		})
	}
}
