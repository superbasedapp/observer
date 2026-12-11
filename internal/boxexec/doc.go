// Package boxexec runs Observer's existing scanner drivers inside one box of a
// remote sandbox (the security assessments module's "box_assessment" kind). It is
// the extrun.Executor over a sandboxremote.Client's Exec, and the extrun.Runner
// wiring that lets a driver (Opengrep) keep its flags, caps, canary self-test and
// exit-code table while the program it starts lives in a box instead of on this
// machine.
//
// What the box is trusted for, and what it is not:
//
//   - The tools in the box are the daemon's own verified, pinned bytes, uploaded
//     by the daemon (Upload) and re-hashed in the box before the first run; a tool
//     whose digest in the box differs from the one the daemon holds is refused
//     (ErrDigestMismatch), the same rule the local runner applies. A system
//     program the box image has is hashed in the box and is the box's word, not
//     the daemon's.
//   - What comes back is bytes the box wrote. This package returns them as the
//     program's stdout, stderr and read files; it decides nothing about them. The
//     security assessments module (internal/secassesssvc and the cmd layer) passes
//     them through its confined reader, the redactor and the reference check
//     against the daemon's own copy of the files, and never takes the box's word
//     for a verdict.
//   - The program's caps are held as the box allows: the wall time by a timer on
//     this side (and a sweep of the box's processes that carry the run's marker),
//     the output caps by cutting the stream, the memory, CPU and file size caps by
//     the shell's ulimit before the program starts. The executor reports each cap
//     as the state it actually held it in (extrun.CapApplied), never better.
//
// The package does no file or process I/O of its own: it speaks to the box through
// the Box interface (a subset of sandboxremote.Client) and reads the daemon's local
// copies of the tools through the Open function of each Tool.
package boxexec
