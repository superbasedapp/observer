//go:build !windows

package docextractproc

// noJob is the childJob where the child sets its own limits (no job
// object): nothing to release, no accounting.
type noJob struct{}

func (noJob) release()        {}
func (noJob) limitKills() int { return -1 }
