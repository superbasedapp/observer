package extrun

// withUsage copies what the executor read of a run's usage and start into
// its record. A value whose Measured flag is false is not a reading, so it
// is recorded as zero, never as whatever the executor left there.
func withUsage(res Result, f ExecFacts) Result {
	res.CPU, res.CPUMeasured = 0, false
	if f.CPUMeasured && f.CPU >= 0 {
		res.CPU, res.CPUMeasured = f.CPU, true
	}
	res.PeakMemoryBytes, res.PeakMemoryMeasured = 0, false
	if f.PeakMemoryMeasured && f.PeakMemoryBytes >= 0 {
		res.PeakMemoryBytes, res.PeakMemoryMeasured = f.PeakMemoryBytes, true
	}
	res.Startup, res.StartupMeasured = 0, false
	if f.StartupMeasured && f.Startup >= 0 {
		res.Startup, res.StartupMeasured = f.Startup, true
	}
	return res
}
