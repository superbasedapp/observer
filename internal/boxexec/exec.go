package boxexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
)

// Box is the part of a sandboxremote.Client the executor uses.
type Box interface {
	Exec(ctx context.Context, id string, spec sandboxremote.ExecSpec) (sandboxremote.Process, error)
	WriteFiles(ctx context.Context, id string, files []sandboxremote.UploadFile) error
	ReadFile(ctx context.Context, id, path string, max int64) ([]byte, error)
}

// MarkerEnv is the environment variable every program of a run carries, with a
// per-run value, so a sweep can find the processes a killed run left behind.
const MarkerEnv = "OBSERVER_BOX_RUN"

// waitGrace is how long past the program's wall time the executor waits for the
// box to report an exit.
const waitGrace = 30 * time.Second

// exitCapNotApplied is the exit status of the prelude when a cap could not be
// set: the program never started.
const exitCapNotApplied = 125

// capFailedWord is what the prelude says on stderr when it exits with
// exitCapNotApplied.
const capFailedWord = "observer-box: a resource cap could not be applied"

// Executor is the extrun.Executor of one box. It is safe for concurrent use.
type Executor struct {
	Box Box
	// ID is the box's id.
	ID string
	// Now is the clock (nil is time.Now).
	Now func() time.Time
	// Nonce returns a fresh random word for the run marker (nil is a time-based
	// word; production wiring injects a random one).
	Nonce func() string

	mu  sync.Mutex
	seq int
}

var _ extrun.Executor = (*Executor)(nil)

// Platform says which caps the executor holds in a box and how.
func (e *Executor) Platform() extrun.Platform {
	return extrun.Platform{
		GOOS: "linux",
		Caps: map[extrun.Cap]extrun.CapState{
			extrun.CapWall:     extrun.CapEnforced,
			extrun.CapStdout:   extrun.CapEnforced,
			extrun.CapStderr:   extrun.CapEnforced,
			extrun.CapMemory:   extrun.CapBestEffort,
			extrun.CapCPU:      extrun.CapBestEffort,
			extrun.CapFileSize: extrun.CapBestEffort,
			// The box's own process limit is the wall; the executor counts nothing.
			extrun.CapChildren: extrun.CapNotEnforced,
		},
		ChildrenUnit: extrun.UnitTasks,
	}
}

func (e *Executor) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Executor) marker() string {
	if e.Nonce != nil {
		return e.Nonce()
	}
	e.mu.Lock()
	e.seq++
	n := e.seq
	e.mu.Unlock()
	return strconv.FormatInt(e.now().UnixNano(), 36) + "-" + strconv.Itoa(n)
}

// Quote quotes one word for sh.
func Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// script builds the one sh -c script a plan runs as: make the directories, set
// the caps with ulimit, then exec the program under an empty environment plus
// exactly the plan's own (env -i), so nothing the box's shell carries reaches it.
func script(p extrun.Plan, marker string) string {
	var b strings.Builder
	if len(p.MakeDirs) > 0 {
		b.WriteString("mkdir -p --")
		for _, d := range p.MakeDirs {
			b.WriteString(" " + Quote(d))
		}
		b.WriteString(" || exit " + strconv.Itoa(exitCapNotApplied) + "; ")
	}
	fail := " || { echo " + Quote(capFailedWord) + " >&2; exit " + strconv.Itoa(exitCapNotApplied) + "; }; "
	if m := p.Limits.MemoryBytes; m > 0 {
		b.WriteString("ulimit -S -d " + strconv.FormatInt((m+1023)/1024, 10) + fail)
	}
	if s := extrun.CPUSeconds(p.Limits.CPU); s > 0 {
		b.WriteString("ulimit -S -t " + strconv.FormatInt(s, 10) + fail)
	}
	if f := p.Limits.FileBytes; f > 0 {
		// POSIX ulimit -f counts 512-byte blocks.
		b.WriteString("ulimit -S -f " + strconv.FormatInt((f+511)/512, 10) + fail)
	}
	b.WriteString("exec env -i " + Quote(MarkerEnv+"="+marker))
	for _, kv := range p.Env {
		b.WriteString(" " + Quote(kv))
	}
	b.WriteString(" " + Quote(p.Path))
	for _, a := range p.Args {
		b.WriteString(" " + Quote(a))
	}
	return b.String()
}

// capWriter keeps at most limit bytes and says whether more arrived.
type capWriter struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int64
	over  bool
	hit   chan struct{}
	once  sync.Once
}

func newCapWriter(limit int64) *capWriter { return &capWriter{limit: limit, hit: make(chan struct{})} }

func (w *capWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if room := w.limit - int64(w.buf.Len()); int64(len(b)) > room {
		if room > 0 {
			w.buf.Write(b[:room])
		}
		w.over = true
		w.once.Do(func() { close(w.hit) })
		return len(b), nil
	}
	w.buf.Write(b)
	return len(b), nil
}

func (w *capWriter) bytes() ([]byte, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Clone(w.buf.Bytes()), w.over
}

// Exec runs the plan in the box and reports what happened. It never returns an
// error: a run that could not start says so in ExecFacts.StartErr.
func (e *Executor) Exec(ctx context.Context, p extrun.Plan) extrun.ExecFacts {
	facts := extrun.ExecFacts{PeakChildren: -1}
	if !path.IsAbs(p.Path) {
		facts.StartErr = "the program path is not an absolute path in the box"
		return facts
	}
	// Zero output and wall caps take the runner's defaults, as in extrun.Runner.
	lim, ok := extrun.ResolveLimits(p.Limits)
	if !ok {
		facts.StartErr = "a limit is negative"
		return facts
	}
	p.Limits = lim
	marker := e.marker()
	spec := sandboxremote.ExecSpec{Argv: []string{"/bin/sh", "-c", script(p, marker)}, Cwd: p.Dir}
	if len(p.Stdin) > 0 {
		spec.StdinData = p.Stdin
	}
	stderr := newCapWriter(p.Limits.StderrBytes)
	spec.Stderr = stderr
	start := e.now()
	rctx, cancel := context.WithTimeout(ctx, p.Limits.Wall)
	defer cancel()
	proc, err := e.Box.Exec(rctx, e.ID, spec)
	if err != nil {
		facts.StartErr = "the box did not start the command: " + oneLine(err.Error())
		return facts
	}
	defer func() { _ = proc.Close() }()
	stdout := newCapWriter(p.Limits.StdoutBytes)
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		_, _ = io.Copy(stdout, proc)
	}()
	waited := make(chan struct{})
	var code int
	var werr error
	// The exit wait is bounded: a box that never reports an exit must not leave this
	// goroutine (and the caller's cleanup behind it) waiting past the program's own
	// wall time and a grace.
	wctx, wcancel := context.WithTimeout(context.WithoutCancel(ctx), p.Limits.Wall+waitGrace)
	defer wcancel()
	go func() {
		defer close(waited)
		<-copied // the stream ends at the exit event
		code, werr = proc.Wait(wctx)
	}()
	killed := extrun.KillNone
	select {
	case <-waited:
	case <-stdout.hit:
		killed = extrun.KillOutputCap
	case <-stderr.hit:
		killed = extrun.KillOutputCap
	case <-rctx.Done():
		killed = extrun.KillTimeout
		if ctx.Err() != nil {
			killed = extrun.KillCanceled
		}
	}
	if killed != extrun.KillNone {
		_ = proc.Kill(context.WithoutCancel(ctx))
		e.sweep(ctx, marker)
		_ = proc.Close()
		select {
		case <-waited:
		case <-time.After(5 * time.Second):
		}
	}
	facts.KillReason = killed
	facts.Duration = e.now().Sub(start)
	so, soOver := stdout.bytes()
	se, seOver := stderr.bytes()
	facts.Stdout, facts.StdoutTruncated = so, soOver
	facts.Stderr, facts.StderrTruncated = se, seOver
	facts.Applied = e.applied(p)
	switch {
	case killed != extrun.KillNone:
		facts.ExitCode = -1
	case werr != nil:
		facts.StartErr = "the box lost the command's result: " + oneLine(werr.Error())
	default:
		facts.ExitCode = code
		if code == exitCapNotApplied && bytes.Contains(se, []byte(capFailedWord)) {
			facts.StartErr = "a resource cap could not be applied in the box, so the program was not started"
		}
	}
	return facts
}

// applied reports the caps as this executor held them.
func (e *Executor) applied(p extrun.Plan) map[extrun.Cap]extrun.CapApplied {
	m := map[extrun.Cap]extrun.CapApplied{
		extrun.CapWall:   {State: extrun.CapEnforced, Mechanism: extrun.MechTimer},
		extrun.CapStdout: {State: extrun.CapEnforced, Mechanism: extrun.MechPipe},
		extrun.CapStderr: {State: extrun.CapEnforced, Mechanism: extrun.MechPipe},
	}
	if p.Limits.MemoryBytes > 0 {
		m[extrun.CapMemory] = extrun.CapApplied{State: extrun.CapBestEffort, Mechanism: extrun.MechRlimitData}
	}
	if p.Limits.CPU > 0 {
		m[extrun.CapCPU] = extrun.CapApplied{State: extrun.CapBestEffort, Mechanism: extrun.MechRlimitCPU}
	}
	if p.Limits.FileBytes > 0 {
		m[extrun.CapFileSize] = extrun.CapApplied{State: extrun.CapBestEffort, Mechanism: extrun.MechRlimitFsize}
	}
	return m
}

// sweepScript kills every process of the box user whose environment carries the
// marker. Argument 1 is the marker's NAME=value.
const sweepScript = `for d in /proc/[0-9]*; do p=${d#/proc/}; [ "$p" = "$$" ] && continue; if tr '\0' '\n' < "$d/environ" 2>/dev/null | grep -qxF -- "$1"; then kill -KILL "$p" 2>/dev/null; fi; done; exit 0`

// sweep kills what a cut-off run left in the box. Best effort: the box is deleted
// at the end of the assessment whatever this finds.
func (e *Executor) sweep(ctx context.Context, marker string) {
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	proc, err := e.Box.Exec(sctx, e.ID, sandboxremote.ExecSpec{Argv: []string{"/bin/sh", "-c", sweepScript, "sh", MarkerEnv + "=" + marker}})
	if err != nil {
		return
	}
	defer func() { _ = proc.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(proc, 4096))
	_, _ = proc.Wait(sctx)
}

// Output runs argv in the box for a short helper command (a hash, a listing, a
// test) and returns its stdout and exit status, at most limit bytes of stdout.
func (e *Executor) Output(ctx context.Context, argv []string, limit int64) ([]byte, int, error) {
	if len(argv) == 0 {
		return nil, 0, errors.New("boxexec: no command")
	}
	proc, err := e.Box.Exec(ctx, e.ID, sandboxremote.ExecSpec{Argv: argv})
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = proc.Close() }()
	out, _ := io.ReadAll(io.LimitReader(proc, limit))
	code, err := proc.Wait(ctx)
	return out, code, err
}

// oneLine keeps a vendor sentence on one line, cut short.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// Describe names the executor for logs, never carrying a credential.
func (e *Executor) Describe() string { return fmt.Sprintf("a command in box %s", e.ID) }
