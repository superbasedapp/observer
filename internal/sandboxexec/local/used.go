package local

import (
	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/sandboxexec"
)

// notStarted are the runner outcomes of a run whose program never started:
// nothing was measured.
var notStarted = map[extrun.Outcome]bool{
	extrun.OutcomeRefused:     true,
	extrun.OutcomeStartFailed: true,
	extrun.OutcomeCached:      true,
}

// usedFromResult is the ONE place an execution's usage is read from the
// runner's record (contract C3-4: a key absent means "not measured", never
// 0). wall_ms comes from Duration and output_bytes from the captured stdout
// and stderr lengths, each only when the program started. cpu_ms,
// memory_peak_bytes and startup_ms come from the runner's measurements
// (MP-W3-1, W3-EXECLEDGER: cgroup reads and the startup clock), each only
// when the runner says it measured it. egress_bytes stays absent (the run
// has no network). Milliseconds truncate, as wall_ms does (a floor).
func usedFromResult(res extrun.Result) map[string]int64 {
	used := map[string]int64{}
	if notStarted[res.Outcome] {
		return used
	}
	used[sandboxexec.UsageWallMS] = res.Duration.Milliseconds()
	used[sandboxexec.UsageOutputBytes] = int64(len(res.Stdout) + len(res.Stderr))
	if res.CPUMeasured {
		used[sandboxexec.UsageCPUMS] = res.CPU.Milliseconds()
	}
	if res.PeakMemoryMeasured {
		used[sandboxexec.UsageMemoryPeakBytes] = res.PeakMemoryBytes
	}
	if res.StartupMeasured {
		used[sandboxexec.UsageStartupMS] = res.Startup.Milliseconds()
	}
	return used
}
