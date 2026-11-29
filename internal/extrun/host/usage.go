package host

import (
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/extrun"
)

// runUsage is what one finished run used, as read from the mechanism that
// held it. A field whose ok flag is false was not read.
type runUsage struct {
	cpu    time.Duration
	cpuOK  bool
	peak   int64
	peakOK bool
}

// usageReader is a procGroup that can read what its run used. Only the
// Linux per-run cgroup v2 group is one (cgroupGroup, its cpu.stat and
// memory.peak).
type usageReader interface {
	usage() runUsage
}

// usageRow is one row of the usage table: an OS and a containment rung on
// which a finished run's group is read for what the run used.
type usageRow struct {
	goos string
	rung extrun.Rung
}

// usageRows says, as data, where a run's usage is read: only a Linux run
// held by its own cgroup v2, which keeps CPU time and the memory peak for
// everything in it. A Windows job object keeps accounting too
// (JOBOBJECT_BASIC_ACCOUNTING_INFORMATION's user and kernel time, the
// extended limit information's peak job memory), but reading it is a later
// row; a process group, the isolation pid namespace and the program alone
// have nothing to read, so those runs, and every run on macOS and the BSDs,
// stay not measured.
var usageRows = []usageRow{
	{goos: "linux", rung: extrun.RungCgroup},
}

// readsUsage reports whether a run on goos held by rung is read for what it
// used.
func readsUsage(goos string, rung extrun.Rung) bool {
	for _, r := range usageRows {
		if r.goos == goos && r.rung == rung {
			return true
		}
	}
	return false
}

// usageOf reads what a finished run used through its group g, when the
// usage table names the run's OS and rung and the group can be read; else
// nothing is measured.
func usageOf(goos string, rung extrun.Rung, g procGroup) runUsage {
	if !readsUsage(goos, rung) {
		return runUsage{}
	}
	if ur, ok := g.(usageReader); ok {
		return ur.usage()
	}
	return runUsage{}
}

// setUsage puts what was read into the run's facts; a value not read stays
// not measured (zero).
func setUsage(f *extrun.ExecFacts, u runUsage) {
	f.CPU, f.CPUMeasured = 0, false
	if u.cpuOK {
		f.CPU, f.CPUMeasured = u.cpu, true
	}
	f.PeakMemoryBytes, f.PeakMemoryMeasured = 0, false
	if u.peakOK {
		f.PeakMemoryBytes, f.PeakMemoryMeasured = u.peak, true
	}
}

// The cgroup v2 files the usage is read from.
const (
	cgroupCPUStat    = "cpu.stat"
	cgroupMemoryPeak = "memory.peak"
)

// cgroupUsage reads a cgroup v2 directory's usage through read (which reads
// one file of the directory by name): the CPU time from cpu.stat's
// usage_usec and the memory peak from memory.peak. A file that is missing
// (older kernels have no memory.peak; a cgroup without the memory
// controller has neither memory file), unreadable or unparseable leaves its
// value not measured; it is never an error that fails the run.
func cgroupUsage(read func(name string) ([]byte, error)) runUsage {
	var u runUsage
	if data, err := read(cgroupCPUStat); err == nil {
		if usec, ok := parseCPUStat(string(data)); ok {
			u.cpu, u.cpuOK = usecDuration(usec)
		}
	}
	if data, err := read(cgroupMemoryPeak); err == nil {
		u.peak, u.peakOK = parseMemoryPeak(string(data))
	}
	return u
}

// parseCPUStat returns usage_usec from a cgroup v2 cpu.stat file: lines of
// "<key> <value>", usage_usec being the CPU time (user and system) of
// everything that ran in the cgroup, in microseconds. ok is false when the
// key is missing or its value is not a non-negative integer.
func parseCPUStat(s string) (usec int64, ok bool) {
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || f[0] != "usage_usec" {
			continue
		}
		n, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || n < 0 {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// parseMemoryPeak returns the bytes of a cgroup v2 memory.peak file: one
// non-negative integer, the most memory charged to the cgroup at once. ok
// is false for anything else.
func parseMemoryPeak(s string) (bytes int64, ok bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// usecDuration turns microseconds into a duration; ok is false when the
// value does not fit.
func usecDuration(usec int64) (time.Duration, bool) {
	if usec < 0 || usec > math.MaxInt64/int64(time.Microsecond) {
		return 0, false
	}
	return time.Duration(usec) * time.Microsecond, true
}
