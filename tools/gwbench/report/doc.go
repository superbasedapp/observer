// Package report joins gwbench repeats into per-cell, per-target results:
// for every metric, the median over repeats with a 95% bootstrap interval
// (stats.MedianCI), and the added latency of every target over the direct
// baseline, computed per percentile from PAIRED repeats (repeat r of the
// target minus repeat r of the baseline, run back to back), never from an
// internal processing time (benchmark plan rules 2 and 6).
package report
