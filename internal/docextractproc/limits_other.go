//go:build !unix && !windows

package docextractproc

import "time"

// No OS limits on other systems: the in-process meter alone, and the
// parent's wall-time kill.

func setMemoryLimit(int64) error { return nil }

func setCPULimit(time.Duration) error { return nil }

func setFileLimits(uint64) error { return nil }
