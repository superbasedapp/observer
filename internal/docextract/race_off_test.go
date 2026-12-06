//go:build !race

package docextract

// raceSlowdown is 1 in the ordinary build: the bomb fixtures' wall-time
// slack applies as written (see race_on_test.go for the race build).
const raceSlowdown = 1
