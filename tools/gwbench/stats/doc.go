// Package stats holds the statistics the gwbench harness reports with: an
// HDR-style histogram (log-linear buckets, 3 significant digits) with
// nearest-rank percentiles, a deterministic percentile bootstrap over repeats,
// and the Wilson score interval for proportions.
//
// It is written for the harness and imports only the standard library.
// internal/benchmark (stats.go: Wilson, PairedDelta's bootstrap, percentile)
// is the reference implementation the tests were checked against; it is never
// imported, so tools/gwbench stays publishable without the private tree
// (benchmark plan section 5, review F-10).
package stats
