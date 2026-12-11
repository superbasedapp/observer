//go:build unix

package termsession

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// newOSSpawner returns the unix creack/pty-backed spawner.
func newOSSpawner() Spawner { return unixSpawner{} }

// ptySupported reports whether this OS can host an in-process PTY. Unix has
// creack/pty, so the embedded web terminal is available; the windows build
// returns false (see spawn_windows.go). cmd uses this to leave the launch
// seam unwired on an unsupported OS — the "Launch here" affordance then
// simply doesn't appear, while the platform-independent handoff-doc
// migration ("Write handover doc") is unaffected.
func ptySupported() bool { return true }

// unixSpawner starts an observer launcher in a pseudo-terminal. creack/pty's
// StartWithSize puts the child in a new session (Setsid) with the pty as its
// controlling terminal, so the child is a process-group leader (pgid == pid)
// — killing the negative pid reaps the whole `observer <tool>` → `<tool>`
// tree, not just the launcher.
type unixSpawner struct{}

func (unixSpawner) Spawn(spec Spec) (PTY, error) {
	// Resolve argv[0] through the shared helper rather than leaving it to
	// exec.Command's implicit LookPath, so the Spec argv contract (and the
	// cwd-only refusal) lives in ONE place for both platforms. exec.Command
	// then finds cmd.Path already absolute and re-runs a no-op lookup.
	argv, err := resolveSpawnArgv(spec.argv())
	if err != nil {
		return nil, err
	}
	//nolint:gosec // argv is fully server-derived from a validated Spec
	// (BinPath from os.Executable, Subcommand from the capability registry,
	// SessionID/Carry validated by the dashboard) — never client argv.
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = spec.Env
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	// Fresh launches set the child cwd to the validated, canonicalized project
	// root (F1); a handoff launch leaves Dir empty (inherit the daemon cwd).
	cmd.Dir = spec.Dir
	// Inherit the trusted out-of-band control-channel FD(s) at fd 3+ (F1).
	cmd.ExtraFiles = spec.ExtraFiles

	ws := &pty.Winsize{Rows: spec.Rows, Cols: spec.Cols}
	f, err := pty.StartWithSize(cmd, ws)
	if err != nil {
		if errors.Is(err, pty.ErrUnsupported) {
			return nil, ErrPlatformUnsupported
		}
		return nil, fmt.Errorf("termsession: start pty for observer %s: %w", spec.Subcommand, err)
	}
	return &unixPTY{f: f, cmd: cmd, grace: spec.killGrace()}, nil
}

// The unix backend reports its child's pid, so the Manager can publish a
// ProcessEvent for it (compile-time pin — the windows sibling has the same
// assertion, so neither platform can silently lose the seam).
var _ ProcessReporter = (*unixPTY)(nil)

// unixPTY wraps a creack/pty master fd and its process.
type unixPTY struct {
	f        *os.File
	cmd      *exec.Cmd
	killOnce sync.Once
	// waited is set once Wait has returned: the leader is reaped, so Kill
	// signals the group only while members of its own remain and no process
	// holds the leader's id (orphanGroupLive).
	waited atomic.Bool
	// grace is the SIGTERM-to-SIGKILL wait (Spec.killGrace).
	grace time.Duration
}

// Pid implements [ProcessReporter]: the OS pid of the launcher child, which
// is also its process-group id (StartWithSize sets Setsid). 0 once the
// process handle is gone. This is the pid an injected process-attribution
// sink seeds against — the whole `observer <tool>` → `<tool>` subtree hangs
// off it.
func (p *unixPTY) Pid() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *unixPTY) Read(b []byte) (int, error)  { return p.f.Read(b) }
func (p *unixPTY) Write(b []byte) (int, error) { return p.f.Write(b) }
func (p *unixPTY) Close() error                { return p.f.Close() }

func (p *unixPTY) Resize(rows, cols uint16) error {
	return pty.Setsize(p.f, &pty.Winsize{Rows: rows, Cols: cols})
}

// Wait blocks until the launcher process exits and returns its exit code.
func (p *unixPTY) Wait() (int, error) {
	err := p.cmd.Wait()
	p.waited.Store(true)
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return -1, err
}

// Kill force-reaps the whole process group and closes the master fd. It is
// idempotent and does not block. A graceful SIGTERM is sent first; a
// SIGKILL after the spec's kill grace (DefaultKillGrace unless the spec set
// one) backstops a group that ignores it, and only a group seen alive at
// every probe since the SIGTERM gets it (reapGroup).
//
// Once Wait has returned the leader is reaped, but a background or nohup
// job it started may still run in its group. That group is signalled only
// while it is still the terminal's (orphanGroupLive): no process holds the
// leader's id and the group answers a probe. When the group is gone nothing
// is sent.
func (p *unixPTY) Kill() error {
	p.killOnce.Do(func() {
		_ = p.f.Close()
		proc := p.cmd.Process
		if proc == nil {
			return
		}
		pgid := proc.Pid // Setsid → the child leads its own process group
		kill := groupKill
		if p.waited.Load() && !orphanGroupLive(pgid, kill) {
			return
		}
		_ = kill(-pgid, syscall.SIGTERM)
		grace := p.grace
		if grace <= 0 {
			grace = DefaultKillGrace
		}
		go reapGroup(pgid, grace, groupProbeEvery, kill, p.waited.Load)
	})
	return nil
}

// orphanGroupLive reports whether the group of a reaped leader still holds
// members of its own: kill(pid, 0) finds no process holding the leader's id
// (ESRCH) and kill(-pgid, 0) succeeds. While any member of the group or the
// leader's session lives the kernel does not hand that id out again, so a
// group found this way is still the terminal's. A process holding the id
// means the group ended and the id was reused; a group probe that fails
// means nothing is left to signal (or nothing this user may signal). Either
// way nothing is sent.
func orphanGroupLive(pgid int, kill func(int, syscall.Signal) error) bool {
	if err := kill(pgid, 0); !errors.Is(err, syscall.ESRCH) {
		return false
	}
	return kill(-pgid, 0) == nil
}

// groupKill sends a signal to a pid or, negated, a process group
// (syscall.Kill); a variable so a test sees every signal sent.
var groupKill = syscall.Kill

// groupProbeEvery is how often reapGroup checks that the group still exists.
var groupProbeEvery = time.Second

// reapGroup waits out a SIGTERMed group's grace, checking about every probe
// that the group still exists (signal 0). Once a check finds it gone
// (ESRCH) it stops for good: the group's id may be reused by an unrelated
// group of the same user, which a SIGKILL minutes later (a hosted run's
// grace is up to MaxKillGrace) would take down. Once the leader is reaped
// (leaderReaped), each check is orphanGroupLive's instead, so a group that
// ended and whose id a new process took is never sent the SIGKILL. A group
// seen alive at every check through the grace, the last one just before,
// gets the SIGKILL.
func reapGroup(pgid int, grace, probe time.Duration, kill func(int, syscall.Signal) error, leaderReaped func() bool) {
	deadline := time.Now().Add(grace)
	for {
		if leaderReaped() {
			if !orphanGroupLive(pgid, kill) {
				return
			}
		} else if err := kill(-pgid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		left := time.Until(deadline)
		if left <= 0 {
			break
		}
		time.Sleep(min(probe, left))
	}
	_ = kill(-pgid, syscall.SIGKILL)
}
