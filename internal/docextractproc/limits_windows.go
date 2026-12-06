//go:build windows

package docextractproc

import "time"

// On Windows the parent assigns the child to a job object with its memory
// and CPU-time limits before it writes the request (runner_windows.go): the
// child has nothing of its own to set.

func setMemoryLimit(int64) error { return nil }

func setCPULimit(time.Duration) error { return nil }

// setFileLimits: the job object limits the child to one process; Windows
// has no descriptor or file-size bound to set here.
func setFileLimits(uint64) error { return nil }
