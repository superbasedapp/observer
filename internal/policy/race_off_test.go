//go:build !race

package policy

// raceDetectorOn reports whether this test binary was built with -race
// (race_on_test.go).
const raceDetectorOn = false
