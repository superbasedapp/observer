//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security

package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"syscall"

	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/scrub"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secrecord"
	"github.com/marmutapp/superbased-observer/internal/secrecordhold"
)

// sandbox_holder_linux.go is the recorder's holder (lane A3 of the security
// gap closure plan, docs/code-security.md "Live recording"). The host helper
// starts it in a user and network space of its own; it brings the loopback up,
// opens the packet tap and the recording file (the box is not started yet, so
// nothing inside can see either), gives up every capability, and runs bwrap
// WITHOUT its own network space, so the box shares this one. The box can then
// reach neither the tap (a packet socket needs a capability the box's user
// space does not hold over this one) nor the file (it is not in any mount of
// the box) nor the holder (it is outside the box's process space).
//
// The holder registers itself in the helper dispatch from here, rather than
// from sandbox_helpers.go, because its redaction rules are the security
// module's (secassess.HiddenHeaderValue) and a build without that module has
// nothing that asks for a recording.

func init() { sandboxHelperFuncs[sandbox.HolderVerb] = runSandboxHolder }

// holderRefuseCode is the status of a holder that could not set up its
// recording: the launch fails closed rather than running an unrecorded box.
const holderRefuseCode = 125

// runSandboxHolder is the holder's entry point (argv after the verb).
func runSandboxHolder(args []string) int {
	// Capabilities belong to a thread: the one that drops them is the one
	// that starts bwrap.
	runtime.LockOSThread()
	h, err := sandbox.ParseHolderArgs(args)
	if err != nil {
		return holderFail(nil, "%v", err)
	}
	ports := make([]uint16, len(h.Record.Ports))
	for i, p := range h.Record.Ports {
		ports[i] = uint16(p) //nolint:gosec // G115: ParseHolderArgs bounded every port to 1..65535
	}
	if h.Probe {
		tap, err := secrecordhold.Open(ports)
		if err != nil {
			return holderFail(nil, "%v", err)
		}
		_ = tap.Close()
		return 0
	}
	scr := scrub.New()
	redact := secrecord.Redactor{
		Header: func(name, value string) string {
			return secassess.HiddenRecordedFields(secassess.HiddenHeaderValue(name, value, scr.String))
		},
		Text: func(s string) string {
			return secassess.HiddenRecordedFields(secassess.ReplayJSONSecrets(scr.String(s)))
		},
	}
	// The holder's own log is redacted before it is written, like the
	// recording: a message can quote a value, and the file is kept.
	var logw io.Writer
	if h.LogFD > 0 {
		syscall.CloseOnExec(h.LogFD) // the box must not inherit the holder's log
		logw = secrecordhold.RedactedLog(os.NewFile(uintptr(h.LogFD), "holder.log"), redact.Text)
	}
	sess, err := secrecordhold.Start(secrecordhold.Config{
		Run: h.Record.Run, Ports: ports, File: h.Record.File, CapBytes: h.Record.CapBytes,
		Redact: redact, Log: logw,
	})
	if err != nil {
		return holderFail(logw, "%v", err)
	}
	if err := secrecordhold.DropCaps(); err != nil {
		_ = sess.Finish(-1, secrecord.EndStopped)
		return holderFail(logw, "the recorder could not give up its privileges: %v", err)
	}
	// What the box is given: the descriptors from 3 on the host helper passed
	// (the out-of-band channel, the start gate, the seccomp program), nothing
	// else. The log descriptor sits after them and is close-on-exec.
	extra := make([]*os.File, 0, h.PassFDs)
	for i := 0; i < h.PassFDs; i++ {
		extra = append(extra, os.NewFile(uintptr(3+i), fmt.Sprintf("fd%d", 3+i)))
	}
	code := runSupervisedChild(h.Command, nil, extra, nil)
	if err := sess.Finish(code, secrecord.EndBoxExited); err != nil {
		fmt.Fprintf(os.Stderr, "observer sandbox: the recording ended with an error: %v\n", err)
	}
	return code
}

// holderFail prints a plain reason on the terminal and in the holder's log and
// returns the refusal status.
func holderFail(logw io.Writer, format string, a ...any) int {
	msg := fmt.Sprintf(format, a...)
	fmt.Fprintf(os.Stderr, "observer sandbox: this box cannot be recorded: %s\n", msg)
	if logw != nil {
		fmt.Fprintf(logw, "holder: %s\n", msg)
	}
	return holderRefuseCode
}
