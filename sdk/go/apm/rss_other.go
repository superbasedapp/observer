//go:build !linux

package apm

// residentBytes: resident memory is read only on Linux, where it is a file
// read (contract runtime_metrics emits go: platforms linux).
func residentBytes() (int64, bool) { return 0, false }
