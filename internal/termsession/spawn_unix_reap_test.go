//go:build unix

package termsession

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// signalLog records the signals a fake kill was asked to send; a group
// probe (signal 0 to -pgid) answers ESRCH once gone says so, and a leader
// probe (signal 0 to the pid) answers ESRCH unless leaderHeld says a
// process holds the leader's id.
type signalLog struct {
	mu      sync.Mutex
	sent    []syscall.Signal
	targets []int
	// goneAfter is how many group probes find the group before it is gone
	// (-1: never gone).
	goneAfter int
	probes    int
	// leaderHeld: a process holds the leader's id (the leader is unreaped,
	// or its id was reused).
	leaderHeld bool
	// heldAfter, when positive, makes the leader's id held from that
	// leader probe on (a reuse during the grace).
	heldAfter    int
	leaderProbes int
}

func (l *signalLog) kill(pid int, sig syscall.Signal) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sent = append(l.sent, sig)
	l.targets = append(l.targets, pid)
	if sig != 0 {
		return nil
	}
	if pid > 0 {
		l.leaderProbes++
		if l.leaderHeld || (l.heldAfter > 0 && l.leaderProbes >= l.heldAfter) {
			return nil
		}
		return syscall.ESRCH
	}
	l.probes++
	if l.goneAfter >= 0 && l.probes > l.goneAfter {
		return syscall.ESRCH
	}
	return nil
}

func (l *signalLog) signals() []syscall.Signal {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.sent)
}

// nonProbes are the real signals sent (signal 0 left out) and their targets.
func (l *signalLog) nonProbes() ([]syscall.Signal, []int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var sigs []syscall.Signal
	var to []int
	for i, s := range l.sent {
		if s != 0 {
			sigs = append(sigs, s)
			to = append(to, l.targets[i])
		}
	}
	return sigs, to
}

// notReaped is reapGroup's leaderReaped for a leader Wait has not reaped.
func notReaped() bool { return false }

// TestReapGroupStopsOnceTheGroupIsGone: a group found gone during the grace
// is never sent the SIGKILL (its id may be reused by an unrelated group by
// the end of a long grace); a group seen alive at every probe gets exactly
// one, at the end of the grace.
func TestReapGroupStopsOnceTheGroupIsGone(t *testing.T) {
	gone := &signalLog{goneAfter: 2}
	start := time.Now()
	reapGroup(4242, 300*time.Millisecond, 5*time.Millisecond, gone.kill, notReaped)
	if slices.Contains(gone.signals(), syscall.SIGKILL) {
		t.Fatalf("a gone group was sent SIGKILL: %v", gone.signals())
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("the reaper waited out the grace after the group was gone (%v)", time.Since(start))
	}

	alive := &signalLog{goneAfter: -1}
	start = time.Now()
	reapGroup(4242, 50*time.Millisecond, 5*time.Millisecond, alive.kill, notReaped)
	got := alive.signals()
	if n := len(got); n < 2 || got[n-1] != syscall.SIGKILL || slices.Index(got, syscall.SIGKILL) != n-1 {
		t.Fatalf("a live group: signals %v, want probes then one SIGKILL", got)
	}
	if got[len(got)-2] != 0 {
		t.Fatalf("the SIGKILL did not follow a probe: %v", got)
	}
	if time.Since(start) < 50*time.Millisecond {
		t.Fatalf("SIGKILL before the grace ran out (%v)", time.Since(start))
	}
}

// TestKillDoesNotSIGKILLAGoneGroup: Kill sends the SIGTERM at once, returns
// without waiting for the grace, is idempotent, and sends no SIGKILL once
// the group is gone.
func TestKillDoesNotSIGKILLAGoneGroup(t *testing.T) {
	log := &signalLog{goneAfter: 1}
	oldKill, oldProbe := groupKill, groupProbeEvery
	groupKill, groupProbeEvery = log.kill, 2*time.Millisecond
	t.Cleanup(func() { groupKill, groupProbeEvery = oldKill, oldProbe })
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	proc, err := os.FindProcess(1 << 22)
	if err != nil {
		t.Fatal(err)
	}
	p := &unixPTY{f: r, cmd: &exec.Cmd{Process: proc}, grace: 200 * time.Millisecond}
	start := time.Now()
	_ = p.Kill()
	_ = p.Kill()
	if time.Since(start) > 100*time.Millisecond {
		t.Fatalf("Kill blocked for %v", time.Since(start))
	}
	time.Sleep(400 * time.Millisecond)
	got := log.signals()
	if slices.Contains(got, syscall.SIGKILL) {
		t.Fatalf("a gone group was sent SIGKILL: %v", got)
	}
	terms := 0
	for _, s := range got {
		if s == syscall.SIGTERM {
			terms++
		}
	}
	if terms != 1 || got[0] != syscall.SIGTERM {
		t.Fatalf("signals %v: want one SIGTERM first", got)
	}
}

// waitedPTY is a unixPTY whose leader (a /bin/true that exits at once) Wait
// has reaped, with a grace of grace.
func waitedPTY(t *testing.T, grace time.Duration) *unixPTY {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	cmd := exec.Command("/bin/true")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &unixPTY{f: r, cmd: cmd, grace: grace}
	if _, err := p.Wait(); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestKillAfterWaitSendsNothing (reattach review rounds 2 and 3, the lead's
// ruling): once Wait has returned, Kill sends nothing when the leader's
// group is gone (kill(-pgid, 0) answers ESRCH), and nothing when a process
// holds the leader's id (the id was reused, so -pgid may name another
// group). Only probes are sent.
func TestKillAfterWaitSendsNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		log  *signalLog
	}{
		{"the group is gone", &signalLog{goneAfter: 0}},
		{"a process holds the leader's id", &signalLog{goneAfter: -1, leaderHeld: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldKill, oldProbe := groupKill, groupProbeEvery
			groupKill, groupProbeEvery = tc.log.kill, 2*time.Millisecond
			t.Cleanup(func() { groupKill, groupProbeEvery = oldKill, oldProbe })
			p := waitedPTY(t, 20*time.Millisecond)
			_ = p.Kill()
			time.Sleep(100 * time.Millisecond)
			if got, _ := tc.log.nonProbes(); len(got) != 0 {
				t.Fatalf("signals after Wait returned: %v", got)
			}
			if len(tc.log.signals()) == 0 {
				t.Fatal("Kill did not probe the leader's id and group")
			}
		})
	}
}

// TestKillAfterWaitSignalsTheOrphanedGroup (the lead's ruling, round 3): a
// job that outlived its reaped leader keeps the group alive, and no process
// holds the leader's id, so Close sends the group the SIGTERM and, while it
// stays the terminal's through the grace, the SIGKILL. A group that ends
// during the grace, or whose leader's id a process takes, gets no SIGKILL.
func TestKillAfterWaitSignalsTheOrphanedGroup(t *testing.T) {
	for _, tc := range []struct {
		name     string
		log      *signalLog
		wantKill bool
	}{
		{"still running through the grace", &signalLog{goneAfter: -1}, true},
		{"ends during the grace", &signalLog{goneAfter: 3}, false},
		{"its id is taken during the grace", &signalLog{goneAfter: -1, heldAfter: 3}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldKill, oldProbe := groupKill, groupProbeEvery
			groupKill, groupProbeEvery = tc.log.kill, 2*time.Millisecond
			t.Cleanup(func() { groupKill, groupProbeEvery = oldKill, oldProbe })
			p := waitedPTY(t, 60*time.Millisecond)
			pgid := p.Pid()
			_ = p.Kill()
			time.Sleep(200 * time.Millisecond)
			sigs, to := tc.log.nonProbes()
			if len(sigs) == 0 || sigs[0] != syscall.SIGTERM || to[0] != -pgid {
				t.Fatalf("signals %v to %v: want a SIGTERM to the group -%d first", sigs, to, pgid)
			}
			gotKill := slices.Contains(sigs, syscall.SIGKILL)
			if gotKill != tc.wantKill {
				t.Fatalf("signals %v: SIGKILL sent %v, want %v", sigs, gotKill, tc.wantKill)
			}
			if gotKill && to[len(to)-1] != -pgid {
				t.Fatalf("the SIGKILL went to %d, not the group -%d", to[len(to)-1], pgid)
			}
		})
	}
}

// procEnded reports whether pid has exited: gone from /proc, or a zombie
// (an orphan's new parent may never reap it).
func procEnded(pid int) bool {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return true
	}
	// The state follows the command name, which is in parentheses.
	i := bytes.LastIndexByte(b, ')')
	return i < 0 || i+2 >= len(b) || b[i+2] == 'Z'
}

// TestCloseAfterWaitReachesARealOrphan runs the rule on real processes: a
// leader in its own session (as the PTY spawn puts it) starts a background
// job in its group and a process that called setsid (as the in-box keeper
// is started), prints both ids and exits. After Wait, Close ends the orphan
// and never signals the process in its own session.
func TestCloseAfterWaitReachesARealOrphan(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("no /proc on this machine")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("no setsid on this machine")
	}
	// setsid forks when it must, so the process in its own session writes
	// its own id to a file rather than the leader printing $!.
	otherID := filepath.Join(t.TempDir(), "other")
	script := `sh -c 'while :; do sleep 0.05; done' >/dev/null 2>&1 </dev/null & echo $!; ` +
		`setsid sh -c 'echo $$ > "$1"; while :; do sleep 0.05; done' sh "` + otherID + `" >/dev/null 2>&1 </dev/null & exit 0`
	var out bytes.Buffer
	cmd := exec.Command("sh", "-c", script)
	cmd.Stdout = &out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &unixPTY{f: r, cmd: cmd, grace: 2 * time.Second}
	if _, err := p.Wait(); err != nil {
		t.Fatal(err)
	}
	orphan, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil {
		t.Fatalf("the leader printed %q, want the background job's id", out.String())
	}
	var other int
	for deadline := time.Now().Add(5 * time.Second); other == 0; {
		if b, err := os.ReadFile(otherID); err == nil && bytes.HasSuffix(b, []byte("\n")) {
			other, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		} else if time.Now().After(deadline) {
			t.Fatal("the process in its own session never wrote its id")
		} else {
			time.Sleep(10 * time.Millisecond)
		}
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-other, syscall.SIGKILL)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	})
	if pg, err := syscall.Getpgid(orphan); err != nil || pg != cmd.Process.Pid {
		t.Fatalf("the background job's group is %d (%v), want the leader's %d", pg, err, cmd.Process.Pid)
	}
	if pg, err := syscall.Getpgid(other); err != nil || pg != other {
		t.Fatalf("the setsid process's group is %d (%v), want its own %d", pg, err, other)
	}
	if procEnded(orphan) || procEnded(other) {
		t.Fatal("a process ended before Close")
	}
	_ = p.Kill()
	deadline := time.Now().Add(5 * time.Second)
	for !procEnded(orphan) {
		if time.Now().After(deadline) {
			t.Fatal("the job that outlived its leader was not ended by Close")
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	if procEnded(other) {
		t.Fatal("Close ended a process in its own session")
	}
}
