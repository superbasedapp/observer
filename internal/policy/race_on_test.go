//go:build race

package policy

// raceDetectorOn reports whether this test binary was built with -race.
// The package's wall-clock ceilings (TestLineVarsOncePerLine,
// TestArithCloses, TestProdPatternGlobCost and the others that read this
// const) skip under it, as internal/guard's latency regressions do: the
// detector inflates CPU-bound work 2-10x and a shared CI runner adds its
// own noise. The ceilings are checked by the run without -race.
const raceDetectorOn = true
