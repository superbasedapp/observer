//go:build !unix

package load

import "time"

// processCPU is not measured on this platform; the report says so.
func processCPU() time.Duration { return 0 }
