//go:build sbo_omit_telemetry

package main

import "testing"

// stubPrivacyTelemetryOn has nothing to stub in a build without the
// telemetry component: the usage-telemetry row is never active there
// (telemetry_omit.go), which egressRowCompiled already expects.
func stubPrivacyTelemetryOn(t *testing.T) { t.Helper() }
