// Package docextractproc runs document extraction (internal/docextract) out
// of the calling server's address space: in a child process of the same
// binary, under operating-system resource limits (v1.49 round 5, operator
// ruling: out-of-process extraction ships in v1.49.0).
//
// The parent (Runner) starts the binary again with the hidden argument
// ChildArg, sends one request on the child's stdin (a header line and the
// file's bytes) and reads one bounded JSON result from its stdout. The
// child (RunChild) sets its own limits before it reads a byte of input:
//
//   - Linux: RLIMIT_DATA (ChildMemoryBytes) and RLIMIT_CPU (the read's
//     deadline plus a second), RLIMIT_NOFILE (ChildMaxFiles), RLIMIT_FSIZE
//     and RLIMIT_CORE 0 (it writes no file and dumps no core), and
//     debug.SetMemoryLimit below RLIMIT_DATA so the collector works before
//     the hard bound is reached. RLIMIT_AS is not used: a Go program cannot
//     start under it (internal/extrun).
//   - macOS and the BSDs: RLIMIT_CPU, the descriptor, file-size and core
//     bounds and the soft memory limit; RLIMIT_DATA is set but macOS does
//     not enforce it, so memory there is bounded by the in-process meter
//     and the soft limit alone (stated in docs/admission-setup.md).
//   - Windows: the child starts with no console window (CREATE_NO_WINDOW),
//     and the parent assigns it to a job object with a process memory
//     limit, a process CPU-time limit, one active process and
//     kill-on-close (internal/jobobject) before it writes the request, so
//     the child cannot read input before its limits hold. This path is
//     built and vetted for Windows but has not yet run live there.
//
// This is resource isolation, not a security sandbox: the child runs as
// the same user, in the same working directory, with the same view of the
// filesystem as the server, and the whole binary's package initialisation
// runs before main reaches Dispatch. What bounds it is the OS limits above
// and the parent's kill; that it opens no file and no connection is a
// property of the code it runs (RunChild and docextract.Extract), pinned by
// tests/invariant/docextract_child_test.go, not an OS restriction.
//
// The parent kills the child at the deadline (plus a short grace) and on
// any overrun. A killed, crashed or oversized child is reported unread
// ("unread:time" or "unread:bytes", Outcome), never read; the in-process
// meter (docextract's per-document meter) still runs inside the child as the
// second line of defence. The read-slot limiter and the content-hash cache
// stay in the parent (internal/promptturn): a cache hit never spawns.
//
// The child's code path has no network: main dispatches it before any of
// the binary's own start-up work, and the only work it does is
// docextract.Extract (a pure package, pinned free of net, os and os/exec by
// its imports_test). Its environment is empty (SystemRoot alone on
// Windows), so no secret of the parent's environment reaches it.
//
// A child read that does not read is counted by its outcome table row and
// logged (rate-limited: one line per row per minute, with the exit status
// and the first line of the child's stderr, never file content); a binary
// runs one small file through the child at start (StartSelfCheck) and logs
// one error line if it fails; CurrentStatus feeds doctor and health.
//
// The switch (OBSERVER_FILE_EXTRACTION=in_process) reads in the server's
// own process instead: the per-document meter alone then bounds a hostile
// file, with no OS limit behind it.
package docextractproc
