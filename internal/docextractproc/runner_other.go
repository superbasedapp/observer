//go:build !unix && !windows

package docextractproc

import (
	"os"
	"os/exec"
	"time"
)

const windowsHost = false

func selfExe() (string, error) { return os.Executable() }

func prepare(*exec.Cmd) {}

func contain(*exec.Cmd, time.Duration) (childJob, error) { return noJob{}, nil }

func endEvidence(*os.ProcessState, time.Duration) cpuEvidence { return cpuEvidence{limitKills: -1} }
