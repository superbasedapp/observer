package docextractproc

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/docextract"
)

// Grace is how long past the read's deadline the parent lets a child run
// before it kills it: the child's own clock stops the read at the deadline
// (a partial read, ReasonTime), and this covers the write of that answer.
const Grace = 500 * time.Millisecond

// Runner starts file-extraction children of one binary. The zero value is
// not usable: New.
type Runner struct {
	exe string
	// args follow ChildArg (tests name a fake child's behaviour).
	args []string
	// env is the child's whole environment (empty but for what the OS
	// needs to start a process).
	env []string
}

// New is a runner of the running binary (its own image on Linux, through
// /proc/self/exe, so a binary replaced on disk by an update still starts
// the same code as the parent).
func New() (*Runner, error) {
	exe, err := selfExe()
	if err != nil {
		return nil, err
	}
	return &Runner{exe: exe, env: childEnv(os.Getenv)}, nil
}

// newRunner is a runner of exe with args after ChildArg (tests run the
// test binary as the child).
func newRunner(exe string, args ...string) *Runner {
	return &Runner{exe: exe, args: args, env: childEnv(os.Getenv)}
}

// Extract reads in under lim in a child process: the result, and the
// unread reason when the child did not run to an outcome
// (promptturn.FileExtractor).
func (r *Runner) Extract(in docextract.Input, lim docextract.Limits) (docextract.Result, string) {
	if len(in.Data) > docextract.DefaultMaxInputBytes {
		// The child refuses it too; answered here without a start.
		return docextract.Result{Status: docextract.StatusTooLarge, Reason: docextract.ReasonInput}, ""
	}
	maxChars := lim.MaxChars
	if maxChars <= 0 {
		maxChars = docextract.DefaultMaxChars
	}
	left := docextract.DefaultFileTime
	if !lim.Deadline.IsZero() {
		left = time.Until(lim.Deadline)
	}
	if left < time.Millisecond {
		// Less than the protocol's one-millisecond unit left: the read
		// cannot run in the file's time, so no child is started.
		return docextract.Result{}, docextract.ReasonTime
	}
	res, e := r.run(in, maxChars, left)
	rule := ruleFor(e)
	noteEnding(rule, e, in.Format, len(in.Data))
	if rule.unread != "" {
		return docextract.Result{}, rule.unread
	}
	return res, ""
}

// childStartCPU is the CPU time a job-object bound (Windows) allows the
// child's start-up on top of the read's: the job counts the process's
// whole life and the parent cannot see where start-up ends (on unix the
// child adds what it used itself, setCPULimit). Package initialisation of
// the three binaries measured at most about 0.2 s of CPU on Linux once the
// argon2 decoy moved out of it (v1.49 r6 D-1).
const childStartCPU = 2 * time.Second

// maxStderrBytes bounds what the parent keeps of a child's standard error
// (only its first line reaches a log, stderrExcerpt).
const maxStderrBytes = 4096

// run starts one child, sends it the request and reads its answer.
func (r *Runner) run(in docextract.Input, maxChars int, left time.Duration) (docextract.Result, ending) {
	ctx, cancel := context.WithTimeout(context.Background(), left+Grace)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.exe, append([]string{ChildArg}, r.args...)...) //nolint:gosec // G204: r.exe is this binary's own executable (selfExe), argv the fixed hidden ChildArg (tests add a fake-child mode); no shell, empty environment
	cmd.Env = r.env
	errOut := &limitedBuffer{max: maxStderrBytes}
	cmd.Stderr = errOut
	cmd.WaitDelay = Grace
	prepare(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return docextract.Result{}, ending{exit: "stdin: " + err.Error()}
	}
	out := &limitedBuffer{max: maxResultBytes(maxChars)}
	cmd.Stdout = out
	if err := cmd.Start(); err != nil {
		return docextract.Result{}, ending{exit: "start: " + err.Error()}
	}
	cpu := left + time.Second
	job, err := contain(cmd, cpu+childStartCPU)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return docextract.Result{}, ending{exit: err.Error()}
	}
	defer job.release()
	// The request is written while the child reads it; a child that dies
	// early closes the pipe and the write fails, which Wait reports.
	go func() {
		_ = writeRequest(stdin, in, maxChars, left)
		_ = stdin.Close()
	}()
	_ = cmd.Wait() // the process state below is the outcome, not Wait's error
	e := endingOf(ctx.Err() != nil, cmd.ProcessState, job.limitKills(), cpu)
	e.oversize = out.over
	res, ok := decodeResult(out.Bytes(), maxChars)
	e.wellFormed = ok
	e.stderr = stderrExcerpt(errOut.Bytes())
	return res, e
}

// endingOf is how a started child ended: ctxDone when the parent's
// deadline (plus the grace) passed before Wait returned, ps the process
// state, limitKills the job accounting's limit kills (-1: no job), cpu the
// child's CPU bound.
//
// A child that exited 0 was not killed at the deadline, even when the
// deadline passed while the parent was reaping it (it finished writing
// its answer first): its bounded, checked answer is the read. Wait's own
// error is not consulted, since it reports the context's error for such a
// child too.
func endingOf(ctxDone bool, ps *os.ProcessState, limitKills int, cpu time.Duration) ending {
	e := ending{started: true}
	if ps == nil {
		e.deadline = ctxDone
		e.exit = "no process state"
		return e
	}
	e.exited0 = ps.Success()
	e.deadline = ctxDone && !e.exited0
	ev := endEvidence(ps, cpu)
	ev.limitKills = limitKills
	e.cpuLimit = !e.exited0 && cpuLimitEnded(ev)
	e.exit = ps.String()
	return e
}

// childJob is what contain put the child in: release ends it (and what is
// left in it); limitKills is its accounting of processes the OS ended for
// a limit, -1 where there is no job to ask (unix: the child sets its own
// limits).
type childJob interface {
	release()
	limitKills() int
}

// limitedBuffer keeps at most max bytes; over is set past it (the rest is
// discarded, never kept).
type limitedBuffer struct {
	bytes.Buffer
	max  int64
	over bool
}

// Write keeps what fits and reports every byte written, so the child is
// never blocked on a full pipe.
func (b *limitedBuffer) Write(p []byte) (int, error) {
	room := b.max - int64(b.Len())
	if int64(len(p)) > room {
		b.over = true
		if room > 0 {
			b.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// childEnv is the child's environment: none of the parent's, so no secret
// it holds reaches the child; on Windows SystemRoot alone, which a process
// needs to load its system libraries.
func childEnv(getenv func(string) string) []string {
	env := []string{}
	if v := getenv("SystemRoot"); v != "" && !strings.ContainsAny(v, "\x00\n") && windowsHost {
		env = append(env, "SystemRoot="+v)
	}
	return env
}

// Dispatch must be called first in main of every binary that installs the
// out-of-process extractor: in a child start (args[1] == ChildArg) it runs
// the child and returns its exit code (ok=true); otherwise it returns
// ok=false at once.
func Dispatch(args []string) (int, bool) {
	if len(args) < 2 || args[1] != ChildArg {
		return 0, false
	}
	return RunChild(os.Stdin, os.Stdout), true
}

// ModeEnv is the environment variable that selects the extraction mode.
const ModeEnv = "OBSERVER_FILE_EXTRACTION"

// Modes.
const (
	// ModeProcess reads each file in a resource-limited child (default).
	ModeProcess = "process"
	// ModeInProcess reads in the server's own process: the per-document
	// meter alone bounds a hostile file, with no OS limit behind it.
	ModeInProcess = "in_process"
)

// Extractor is the extractor a binary installs (promptturn.SetFileExtractor)
// under the mode getenv selects, and the mode in force: nil in process
// (the switch, or a runner that cannot be made: its error is returned so
// the binary can say why).
//
// It also records the mode for CurrentStatus and the runner SelfCheck
// starts (a binary calls it once, at start).
func Extractor(getenv func(string) string) (func(docextract.Input, docextract.Limits) (docextract.Result, string), string, error) {
	if strings.TrimSpace(getenv(ModeEnv)) == ModeInProcess {
		setInstalled(nil, ModeInProcess, "")
		return nil, ModeInProcess, nil
	}
	r, err := New()
	if err != nil {
		setInstalled(nil, ModeInProcess, err.Error())
		return nil, ModeInProcess, err
	}
	setInstalled(r, ModeProcess, "")
	return r.Extract, ModeProcess, nil
}
