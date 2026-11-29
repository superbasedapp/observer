// Package autoroute is gwbench's mode for a gateway's `auto` virtual model
// (lane W3-AUTOROUTE; benchmark plan cells D4, D5, D2 and target T16):
//
//   - D4, routing overhead: three arms through one gateway (a direct plan, a
//     group of N, an auto policy of N; N = 2, 4, 8, 16), interleaved per
//     repeat, and the added latency of each arm over the direct arm, paired
//     per repeat, with a bootstrap interval over repeats. The gateway's own
//     decision time is read from a response header when it exposes one;
//     otherwise the output says that only end-to-end added latency was
//     measured.
//   - D5, TTFT through auto: streamed time to first token through auto vs the
//     direct plan to the upstream auto chose, and how many requests the
//     latency objective takes to move off an upstream whose first-byte delay
//     is raised mid-run.
//   - T16 / D2, cost per successful task: a task-set adapter interface (an
//     in-repo synthetic adapter only; nothing is downloaded), two arms
//     (always-frontier, auto), cost accounting that names classifier, retry,
//     cache and gateway costs (present even when zero), success with a Wilson
//     interval, and the pass rule "success inside the 95% CI of
//     always-frontier at >= 30% lower cost".
//
// D4 and D5 are labelled "first to publish" (benchmark plan rule 15): no
// comparable published number exists, so no output says "faster" or names
// another product. T16 is compared only on RouterArena, the router's own
// benchmark (plan decision D-24); a run on any other task set is a D2 or
// plumbing run and its verdict says so.
//
// The pure parts (cells.go, interleave.go, overhead.go, ttft.go, tasks.go,
// cost.go, passrule.go, render.go) take plain values. client.go is the one
// HTTP seam. standin.go is a loopback stand-in gateway for plumbing runs
// only: every response it serves carries StandInHeader, and any run that
// sees that header is labelled a plumbing run, never a result.
//
// Like the rest of tools/gwbench, the package imports nothing under this
// module's internal/ tree (TestGwbenchImportsNoInternalPackage).
package autoroute
