package docextractproc

import (
	"encoding/json"
	"io"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/marmutapp/superbased-observer/internal/docextract"
)

// Child exit codes (the parent reads any but zero as a failed read).
const (
	exitOK         = 0
	exitBadRequest = 3
	exitLimits     = 4
	exitWrite      = 5
)

// RunChild is the child's whole life: set its limits, read one request
// from in, extract, write one result to out. It returns the exit code.
// Nothing is read before the limits hold: a limit that cannot be set fails
// the child (exitLimits), never reads without it.
func RunChild(in io.Reader, out io.Writer) int {
	start := time.Now()
	runtime.GOMAXPROCS(1)
	debug.SetMemoryLimit(ChildSoftMemoryBytes)
	// The CPU bound is set once the deadline is known; the memory and file
	// bounds now, before any input is read.
	if err := setChildLimits(); err != nil {
		return exitLimits
	}
	q, data, err := readRequest(in, docextract.DefaultMaxInputBytes)
	if err != nil {
		return exitBadRequest
	}
	left := time.Duration(q.DeadlineMS) * time.Millisecond
	if err := setCPULimit(left + time.Second); err != nil {
		return exitLimits
	}
	lim := docextract.DefaultLimits()
	lim.MaxChars = q.MaxChars
	lim.Deadline = childDeadline(start, q)
	res := docextract.Extract(docextract.Input{Data: data, Format: docextract.Format(q.Format)}, lim)
	b, err := json.Marshal(result{V: ProtocolVersion, Status: string(res.Status), Reason: res.Reason, Format: string(res.Format), Text: res.Text, Expired: res.Expired})
	if err != nil {
		return exitWrite
	}
	if _, err := out.Write(b); err != nil {
		return exitWrite
	}
	return exitOK
}

// setChildLimits sets the bounds a child holds before it reads: its
// memory (ChildMemoryBytes), at most ChildMaxFiles open descriptors, no
// file written (a file size bound of 0) and no core file (a crash never
// writes the file's bytes to disk).
func setChildLimits() error {
	if err := setMemoryLimit(ChildMemoryBytes); err != nil {
		return err
	}
	return setFileLimits(ChildMaxFiles)
}
