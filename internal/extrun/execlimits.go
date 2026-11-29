package extrun

// The XL-1 limit keys (contract C3-4): the same strings as the backend
// registry's sandboxbackend.ExecLimit* constants. The registry is not
// imported here (this package stays pure); execlimits_test.go pins the two
// equal.
const (
	execLimitWallMS      = "wall_ms"
	execLimitCPUMS       = "cpu_ms"
	execLimitMemoryBytes = "memory_bytes"
	execLimitOutputBytes = "output_bytes"
	execLimitPids        = "pids"
)

// execLimitHold is how the runner holds one XL-1 limit key on one OS
// family: the mechanism it can count on there with nothing set up on the
// host, and, when that mechanism reaches only part of the run on the
// family, the weaker state that says so.
type execLimitHold struct {
	key  string
	mech string
	// partial, when set, replaces the mechanism's own state (it is never
	// stronger; the table test checks).
	partial CapState
}

// execLimitFamily is one row of the per-OS table: the GOOS values the
// production executor (internal/extrun/host) runs the same code on, and
// its holds there.
type execLimitFamily struct {
	goos  []string
	holds []execLimitHold
}

// execLimitFamilies is the per-OS table, one row per family of the
// production executor's build files: Linux (the *_linux.go files), the
// other Unix systems (containment_bsd.go, proc_bsd.go), Windows (the job
// object) and Plan 9 (proc_other.go: the program alone). An OS it does not
// name claims nothing.
var execLimitFamilies = []execLimitFamily{
	{goos: []string{"linux"}, holds: []execLimitHold{
		{key: execLimitWallMS, mech: MechTimer},
		{key: execLimitOutputBytes, mech: MechPipe},
		{key: execLimitCPUMS, mech: MechRlimitCPU},
		{key: execLimitMemoryBytes, mech: MechRlimitData},
		{key: execLimitPids, mech: MechPoll},
	}},
	{goos: []string{"darwin", "freebsd", "netbsd", "openbsd", "dragonfly", "solaris", "illumos", "aix"}, holds: []execLimitHold{
		{key: execLimitWallMS, mech: MechTimer},
		{key: execLimitOutputBytes, mech: MechPipe},
		{key: execLimitCPUMS, mech: MechRlimitCPU},
	}},
	{goos: []string{"windows"}, holds: []execLimitHold{
		{key: execLimitWallMS, mech: MechTimer},
		{key: execLimitOutputBytes, mech: MechPipe},
		{key: execLimitCPUMS, mech: MechJobCPU},
		{key: execLimitMemoryBytes, mech: MechJob},
		{key: execLimitPids, mech: MechJob},
	}},
	{goos: []string{"plan9"}, holds: []execLimitHold{
		{key: execLimitWallMS, mech: MechTimer, partial: CapBestEffort},
		{key: execLimitOutputBytes, mech: MechPipe},
	}},
}

// ExecLimitStates returns the runner's own hold on each XL-1 limit key
// (contract C3-4: wall_ms, cpu_ms, memory_bytes, output_bytes, pids) on
// goos, as the state it can guarantee: what the production executor
// (internal/extrun/host) holds there with nothing set up on the host. Each
// state is the holding mechanism's (MechanismState), through one row per
// OS family. A key the runner cannot hold on goos is absent (read it as
// CapNotEnforced); an OS the table does not name (js, wasip1, an unknown
// GOOS) gets an empty map, so nothing is claimed for it. The map is the
// caller's own.
//
// What each row assumes:
//   - Every family: wall_ms is the wall timer, which kills the run at the
//     cap (its process group on Unix, its job object on Windows), and
//     output_bytes is the pipe cap, which kills the run when stdout or
//     stderr passes its cap. Whether everything the program started ends
//     with it is the containment rung's question (Result.Containment), not
//     this table's.
//   - Linux: cpu_ms is RLIMIT_CPU and memory_bytes RLIMIT_DATA, set before
//     the program's exec by the trampoline, so both assume the binary
//     offers it (TrampolineDispatch first in main, as cmd/observer does;
//     without it they are not enforced). Both are per process, so best
//     effort. pids is the poll of the run's process group in /proc
//     (counting processes), best effort. A delegated cgroup v2 holds
//     memory_bytes (memory.max with memory.swap.max = 0) and pids
//     (pids.max, counting tasks) enforced, but it depends on host setup (a
//     configured cgroup parent, or a systemd scope with Delegate=yes), so
//     it is never claimed here; a run's own record says what it got
//     (Result.Caps).
//   - macOS and the BSDs: cpu_ms is RLIMIT_CPU through the trampoline (the
//     same assumption), best effort. There is no memory cap (RLIMIT_DATA
//     does not bound the allocator there) and no task cap (no /proc to
//     count from).
//   - Windows: the job object holds memory_bytes (the job's committed
//     memory) and pids (ActiveProcessLimit, counting processes) for the
//     whole run from its first instruction, with no setup; cpu_ms is the
//     job's user time, which Windows enforces late, so best effort.
//   - Plan 9: no process group and no job, so the wall timer kills the
//     program alone (best effort); only the output cap holds.
func ExecLimitStates(goos string) map[string]CapState {
	out := map[string]CapState{}
	for _, fam := range execLimitFamilies {
		if !containsString(fam.goos, goos) {
			continue
		}
		for _, h := range fam.holds {
			state := MechanismState(h.mech)
			if h.partial != "" {
				state = h.partial
			}
			out[h.key] = state
		}
		break
	}
	return out
}
