//go:build !sbo_omit_security && sbo_omit_isolation

package main

import "github.com/marmutapp/superbased-observer/internal/secassessreplay"

// replayProbe is nil in a build without the isolation component: the replay's
// box then walks its own minimal platform ladder (Linux, bubblewrap found, both
// smoke checks clear), which fails closed.
func replayProbe() secassessreplay.PlatformProbe { return nil }
