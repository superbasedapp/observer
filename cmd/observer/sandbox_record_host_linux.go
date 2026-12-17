//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/secrecordhold"
)

// sandbox_record_host_linux.go is the host helper's side of the live recording
// (lane A3 of the security gap closure plan). A recorded box is not started by
// the helper directly: the helper starts the holder (sandbox_holder_linux.go)
// in a user and network space of its own, and the holder starts bwrap inside
// that network space. So the chain is
//
//	host helper -> holder (own user + net space, packet tap) -> bwrap -> box
//
// and the helper's post-launch re-check measures bwrap's child as before, plus
// that the box is in the holder's network space and not in the host's. Nothing
// of the tier changes: the model-proxy forward and the egress gateway are unix
// sockets in the per-run socket dir, bound into the box, so the guest helper
// inside the box bridges them from the holder's loopback exactly as it does
// from a space bwrap makes.

// recordHolderTimeout bounds the wait for the holder to start the box.
const recordHolderTimeout = 15 * time.Second

// runRecordedBox runs inner (bwrap and its flags, the start gate already in
// them) inside the holder and returns the run's exit status. recheck measures
// the box's namespaces, matched is the line a measured match prints, and
// scRelease and gateOpen release the start gate (with the seccomp read-back).
func runRecordedBox(h sandbox.HostArgs, inner, env []string, files []*os.File, recheck func(pid int) error, matched string, scRelease func(pid int, open func() error) error, gateOpen func() error) int {
	self, err := os.Executable()
	if err != nil {
		return helperFail("observer sandbox: the recorder cannot find the observer binary: %v", err)
	}
	// The holder's own log: made here, outside the box, and kept next to the
	// recording. The helper's stderr is the box's terminal, so the holder
	// writes its diagnostics here instead.
	logf, err := os.OpenFile(h.Record.LogFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // G304: the path is the one the daemon composed for this run's folder
	if err != nil {
		return helperFail("observer sandbox: the recorder could not create its log: %v", err)
	}
	defer func() { _ = logf.Close() }()
	argv, err := sandbox.HolderArgv(self, *h.Record, len(files), 3+len(files), inner)
	if err != nil {
		return helperFail("observer sandbox: %v", err)
	}
	release := func(holderPid int) error {
		bw, err := waitForHeldChild(holderPid, recordHolderTimeout)
		switch {
		case errors.Is(err, errRecheckChildExited):
			return nil // the holder ended on its own; its message is on the terminal and its status is the run's
		case err != nil:
			return err
		}
		err = recheck(bw)
		if err == nil {
			err = recordedNetCheck(holderPid, bw)
		}
		if errors.Is(err, errRecheckNotMeasured) {
			// A recorded run is judged on what was measured: unlike an
			// unrecorded one, it does not go on unmeasured.
			return fmt.Errorf("built_below_plan: the recorded box's namespaces could not be measured (%w)", err)
		}
		if errors.Is(err, errRecheckChildExited) {
			return nil
		}
		if err := recheckNoticeFor(err, matched, os.Stderr); err != nil {
			return err
		}
		return scRelease(bw, gateOpen)
	}
	return runSupervisedChildAttr(argv, env, append(append([]*os.File(nil), files...), logf), release, secrecordhold.Attr())
}

// waitForHeldChild finds the process the holder started (bwrap), or says the
// holder ended first (errRecheckChildExited) or never started it in time.
func waitForHeldChild(holder int, timeout time.Duration) (int, error) {
	deadline := time.Now().Add(timeout)
	for {
		if c := childFromChildrenFiles(holder); c > 0 {
			return c, nil
		}
		if c := childFromStat(holder, readProcStats()); c > 0 {
			return c, nil
		}
		if !procAlive(holder) {
			return 0, errRecheckChildExited
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("the recorder did not start the box within %s", timeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// recordedNetCheck holds a built recorded box to its plan: its network space
// is the holder's (so the recording sees its traffic) and not the host's. The
// general re-check already required the box's network to differ from the
// host's (the plan's --private-net).
func recordedNetCheck(holder, bwrap int) error {
	child, err := waitForChild(bwrap, recheckChildTimeout)
	if err != nil {
		return fmt.Errorf("%w, state %s: %w", errRecheckNotMeasured, recheckStateNoChild, err)
	}
	held, err := readNSLinks(strconv.Itoa(holder))
	if err != nil {
		return fmt.Errorf("%w, state %s: the recorder: %w", errRecheckNotMeasured, recheckStateUnreadable, err)
	}
	inner, err := readNSLinks(strconv.Itoa(child))
	if err != nil {
		return fmt.Errorf("%w, state %s: sandbox pid %d: %w", errRecheckNotMeasured, recheckStateUnreadable, child, err)
	}
	const netAt = 2 // recheckNamespaces is mnt, pid, net
	if held[netAt] != inner[netAt] {
		return fmt.Errorf("built_below_plan: the box is not in the recorder's network space (%s, the recorder's is %s)", inner[netAt], held[netAt])
	}
	return nil
}
