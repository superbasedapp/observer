//go:build !race

package docextractproc

// raceChildEnv is empty in the ordinary build (see race_on_test.go).
var raceChildEnv []string
