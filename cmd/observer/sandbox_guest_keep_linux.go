//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"

	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/sandboxrelay"
)

// sandbox_guest_keep_linux.go is the detached PTY keeper (`observer
// sandbox-guest keep`), for a row whose box ends a command when the stream
// that started it goes (SandHold: its node ends a terminal session when the
// WebSocket closes; KeeperByExec on the vendor row). The guest PTY keeper of
// sandbox_guest_attach_linux.go lives inside the agent's own exec stream, so
// on such a row it would end with it. This one is started by a plain one-shot
// exec, the way the node's exec-timeout.json tells a client to start a long
// job: the verb reads the run's keeper key from that exec's one-shot stdin,
// starts its own copy again in a new session (setsid, stdio on /dev/null, the
// key on a pipe, never in a file or argv), waits until that copy owns a PTY
// and serves the run's owner-only attach socket, prints one ready line and
// exits 0, so the exec ends at once while the keeper runs on.
//
// The agent starts only at the first authenticated attach (`sandbox-guest
// attach`, which the home side starts over a pipe exec and reaches with the
// same key inside the relay mux), so a home side that cannot attach (a
// Shared sandbox, which has no pipe; an older node) falls back to the
// vendor's own terminal with nothing started twice. When nothing attaches
// within keeperFirstAttachWait, the keeper exits. After the agent exits the
// keeper lingers a while for an attach to collect the status, then exits.
//
// Whether the node keeps a setsid'd process alive after the exec that started
// it returns is the live check (register REM-13); where it does not, the
// first attach finds no keeper, and the run falls back the same way.

// guestKeepVerb is the verb's first argument after `sandbox-guest`.
const guestKeepVerb = "keep"

// guestKeepReady is the line the verb prints once its keeper is serving.
const guestKeepReady = "observer-keeper-ready"

// The keeper's waits; variables for tests.
var (
	// keeperSpawnWait bounds the wait for the detached copy's ready.
	keeperSpawnWait = 30 * time.Second
	// keeperFirstAttachWait: with no attach by then, the keeper exits.
	keeperFirstAttachWait = 10 * time.Minute
	// keeperExitLinger: after the agent exits, the keeper waits this long
	// for an attach to collect its status.
	keeperExitLinger = 2 * time.Minute
	// keeperExitDrain: once the status was sent, the time left for it to
	// go out before the keeper exits.
	keeperExitDrain = 500 * time.Millisecond
)

func init() {
	guestExtraVerbs[guestKeepVerb] = runGuestKeep
}

// guestKeepArgs are the verb's flags.
type guestKeepArgs struct {
	runID      string
	rows, cols uint16
	// child: this is the detached copy (internal; the key is on fd 3 and
	// the ready pipe on fd 4).
	child   bool
	command []string
}

func parseGuestKeepArgs(args []string) (guestKeepArgs, error) {
	set := flag.NewFlagSet("sandbox-guest keep", flag.ContinueOnError)
	set.SetOutput(io.Discard)
	var a guestKeepArgs
	var rows, cols uint
	set.StringVar(&a.runID, "run", "", "")
	set.UintVar(&rows, "rows", 24, "")
	set.UintVar(&cols, "cols", 80, "")
	set.BoolVar(&a.child, "child", false, "")
	if err := set.Parse(args); err != nil {
		return a, err
	}
	if rows == 0 || rows > 1000 || cols == 0 || cols > 1000 {
		return a, errors.New("rows and cols must be 1 to 1000")
	}
	a.rows, a.cols = uint16(rows), uint16(cols) //nolint:gosec // G115: bounded above
	a.command = set.Args()
	if !sandboxrelay.ValidRunID(a.runID) || len(a.command) == 0 {
		return a, errors.New("--run and a command after -- are required")
	}
	return a, nil
}

// argv is the detached copy's own argument list.
func (a guestKeepArgs) childArgv() []string {
	return append([]string{
		"sandbox-guest", guestKeepVerb, "--child", "--run", a.runID,
		"--rows", strconv.Itoa(int(a.rows)), "--cols", strconv.Itoa(int(a.cols)), "--",
	}, a.command...)
}

// readKeeperKeyLine reads the hex keeper key, one line, from the exec's
// one-shot stdin.
func readKeeperKeyLine(r io.Reader) ([]byte, error) {
	line, err := bufio.NewReader(io.LimitReader(r, 256)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(line))
	if err != nil || len(key) != 32 {
		return nil, errors.New("the keeper key on stdin is not 32 bytes of hex")
	}
	return key, nil
}

// runGuestKeep is the verb's entry point.
func runGuestKeep(args []string) int {
	a, err := parseGuestKeepArgs(args)
	if err != nil {
		return helperFail("observer sandbox-guest keep: %v", err)
	}
	if a.child {
		keyFile, readyFile := os.NewFile(3, "keeper-key"), os.NewFile(4, "keeper-ready")
		if keyFile == nil || readyFile == nil {
			return helperFail("observer sandbox-guest keep: the detached keeper has no key or ready pipe")
		}
		key, err := readKeeperKeyLine(keyFile)
		_ = keyFile.Close()
		if err != nil {
			return helperFail("observer sandbox-guest keep: %v", err)
		}
		return keepChild(a, key, sandbox.GuestSocketDir, func() error {
			_, err := readyFile.Write([]byte{'k'})
			_ = readyFile.Close()
			return err
		})
	}
	return guestKeepParent(a, os.Stdin, os.Stdout)
}

// guestKeepParent is the verb as the one-shot exec runs it: the key from in,
// the detached copy started, the ready line on out.
func guestKeepParent(a guestKeepArgs, in io.Reader, out io.Writer) int {
	key, err := readKeeperKeyLine(in)
	if err != nil {
		return helperFail("observer sandbox-guest keep: %v", err)
	}
	if err := guestKeepSpawn(a, key); err != nil {
		return helperFail("observer sandbox-guest keep: %v", err)
	}
	_, _ = fmt.Fprintln(out, guestKeepReady)
	return 0
}

// guestKeeperProcAttr is how the detached keeper is started: a new session,
// so it has no controlling terminal and shares no process group with the
// exec that started it, and neither that exec's end nor a terminal's Close
// that signals what is left of its group ever reaches the keeper
// (TestGuestKeeperHasItsOwnSession).
func guestKeeperProcAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }

// guestKeepCommand builds the detached copy's command (this binary and its
// keeper argv); a variable so a test can run a stand-in through
// guestKeepSpawn and see the process attributes it sets
// (TestGuestKeeperHasItsOwnSession).
var guestKeepCommand = exec.Command

// guestKeepSpawn starts the detached copy and returns once it serves; a
// variable so a test can stand in for the re-exec.
var guestKeepSpawn = func(a guestKeepArgs, key []byte) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	keyR, keyW, err := os.Pipe()
	if err != nil {
		return err
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		_ = keyR.Close()
		_ = keyW.Close()
		return err
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer null.Close()
	//nolint:gosec // G204: this binary's own fixed keeper argv
	cmd := guestKeepCommand(self, a.childArgv()...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = null, null, null
	cmd.ExtraFiles = []*os.File{keyR, readyW}
	cmd.SysProcAttr = guestKeeperProcAttr()
	err = cmd.Start()
	_ = keyR.Close()
	_ = readyW.Close()
	if err != nil {
		_ = keyW.Close()
		_ = readyR.Close()
		return fmt.Errorf("start the keeper: %w", err)
	}
	_, werr := keyW.Write([]byte(hex.EncodeToString(key) + "\n"))
	_ = keyW.Close()
	got := make(chan error, 1)
	go func() {
		b := make([]byte, 1)
		_, rerr := io.ReadFull(readyR, b)
		got <- rerr
	}()
	var rerr error
	select {
	case rerr = <-got:
	case <-time.After(keeperSpawnWait):
		rerr = errors.New("it was not ready in time")
	}
	_ = readyR.Close()
	if werr != nil || rerr != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		return fmt.Errorf("the keeper did not start: %w", errors.Join(werr, rerr))
	}
	// The keeper is no child to wait for: it outlives this process.
	return cmd.Process.Release()
}

// keepChild is the detached keeper: it owns a PTY, serves the run's attach
// socket in dir with key, signals ready, starts the agent at the first
// attach and returns the agent's exit status (1 when nothing attached in
// time).
func keepChild(a guestKeepArgs, key []byte, dir string, ready func() error) int {
	master, slave, err := pty.Open()
	if err != nil {
		return helperFail("observer sandbox-guest keep: open a PTY: %v", err)
	}
	_ = pty.Setsize(master, &pty.Winsize{Rows: a.rows, Cols: a.cols})
	var mu sync.Mutex
	closed := false
	setsize := func(rows, cols uint16) {
		mu.Lock()
		defer mu.Unlock()
		if !closed {
			_ = pty.Setsize(master, &pty.Winsize{Rows: rows, Cols: cols})
		}
	}
	defer func() {
		mu.Lock()
		closed = true
		_ = master.Close()
		mu.Unlock()
	}()
	k := newPTYKeeper(master, setsize, a.runID, key)
	k.quietFirst = true
	ln, err := listenAttach(dir, a.runID)
	if err != nil {
		_ = slave.Close()
		return helperFail("observer sandbox-guest keep: the attach socket: %v", err)
	}
	sock := guestAttachSocket(dir, a.runID)
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sock)
	}()
	go k.serveAttach(ln)
	if err := ready(); err != nil {
		_ = slave.Close()
		return helperFail("observer sandbox-guest keep: signal ready: %v", err)
	}
	select {
	case <-k.attached:
	case <-time.After(keeperFirstAttachWait):
		_ = slave.Close()
		return helperFail("observer sandbox-guest keep: nothing attached within %s, so the agent was not started", keeperFirstAttachWait)
	}
	//nolint:gosec // G204: the planned inner launch the home side composed
	cmd := exec.Command(a.command[0], a.command[1:]...)
	cmd.Env = os.Environ()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		msg := "\r\n[observer: the agent could not start: " + filepath.Base(a.command[0]) + ": " + err.Error() + "]\r\n"
		k.mu.Lock()
		c := k.client
		k.mu.Unlock()
		if c != nil {
			_, _ = c.Write([]byte(msg))
		}
		k.exit(sandboxHelperFailCode)
		lingerForExit(k)
		return sandboxHelperFailCode
	}
	_ = slave.Close()
	go k.pump()
	code := guestWaitCode(cmd.Wait())
	k.exit(code)
	lingerForExit(k)
	return code
}

// lingerForExit waits for an attached client to be sent the exit status
// (then a moment for it to go out), at most keeperExitLinger.
func lingerForExit(k *ptyKeeper) {
	select {
	case <-k.exitSent:
		time.Sleep(keeperExitDrain)
	case <-time.After(keeperExitLinger):
	}
}
