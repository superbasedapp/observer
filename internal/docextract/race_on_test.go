//go:build race

package docextract

// raceSlowdown widens the bomb fixtures' wall-time SLACK (the overrun a
// read may show past its deadline) under the race detector, which
// instruments every memory access of the byte loops these fixtures drive
// and runs them about ten to twenty times slower. The release gate runs this
// package under -race (scripts/ci/cipkgs race); the pdf index re-lex
// fixture's largest step between two clock reads is under 30 ms without
// the detector, and it overran its deadline by 500 ms with it on a 4-CPU
// cloud box and by 760 ms on the gate box. Only the slack is
// widened: the deadline, the heap ceilings and the expected outcomes hold
// as they are, and the clock-read and held-bound tests
// (meteredreader_test.go) do not depend on wall time at all. Same build-tag
// sentinel as internal/scrub's raceLatencyMultiplier.
const raceSlowdown = 5
