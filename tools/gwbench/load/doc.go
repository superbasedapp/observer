// Package load is gwbench's load driver. Its default mode is OPEN LOOP:
// every arrival time is fixed before the run starts (constant or Poisson
// spacing, seeded), and a request is sent at its time whether or not earlier
// requests have answered, so a slow gateway cannot slow the arrivals down and
// hide its own latency (no coordinated omission). Latency is measured from the
// SCHEDULED send time.
//
// The driver checks itself: it reports its own CPU and the skew between each
// scheduled and actual send, and marks a run invalid when the skew p99 exceeds
// 1 ms (benchmark plan section 6.1). A closed-loop concurrency mode exists for
// the concurrency sweeps competitors publish; its results are labelled
// closed_loop because that mode does coordinate with the server.
package load
