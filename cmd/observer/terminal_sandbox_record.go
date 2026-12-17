//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	"github.com/marmutapp/superbased-observer/internal/termsvc"
)

// terminal_sandbox_record.go is the launch side of the live recording (lane
// A3 of the security gap closure plan, docs/code-security.md "Live
// recording"): the checks that refuse a launch which asked to be recorded but
// cannot be, and the request the plan is given. The holder itself is
// sandbox_holder_linux.go, started by the host helper
// (sandbox_record_host_linux.go).

// recordOffHint ends every refusal: the one place the developer can say they
// want the assessment without a recording.
const recordOffHint = " Turn the recording off in Settings, Security, Assessments (security.assessments.record) to run the assessment without it."

// ProbeRecording is the dashboard's dashapi.RecordProber: the holder's
// preflight, run before a launch so the person is told that a box cannot be
// recorded while they can still choose to run it without. It makes no file and
// runs no box.
func (h *sandboxHolder) ProbeRecording(ctx context.Context, ports []int) error {
	return recordHolderProbe(ctx, h.observerBin, ports)
}

// recordRefusal says why a launch that asks to be recorded cannot be, or nil.
// d is the driver the launch chose (nil: bubblewrap); it is checked through the
// registry's capability, never by name. egress is the tier row the box really
// gets (the machine's, or the narrower one the launch asked for, F8).
func (r *sandboxRuntime) recordRefusal(ctx context.Context, d sandboxDriver, egress sandbox.EgressProfile, spec *termsvc.RecordSpec, workspaceRoot string) error {
	backend := sandboxbackend.BackendBwrap
	if d != nil {
		backend = r.driverBackend(d)
	}
	if row, ok := sandboxbackend.Get(backend); !ok || !row.CanRecordLoopback() {
		return fmt.Errorf("terminal_sandbox: this box cannot be recorded: the %q sandbox has no recorder (only bubblewrap does).%s", backend, recordOffHint)
	}
	if egress.Mode == sandbox.EgressHost {
		return fmt.Errorf("terminal_sandbox: this box cannot be recorded: the host network tier shares this machine's network, and the recording needs a network space of the box's own.%s", recordOffHint)
	}
	resolveRecordFolder(spec)
	req := recordRequestOf(spec)
	if err := req.Validate(); err != nil {
		return fmt.Errorf("terminal_sandbox: this box cannot be recorded: %w", err)
	}
	// The recording lives in a folder outside every mount of the box: never in
	// the project (the box can write there) or the workspace it is given.
	for _, p := range []string{req.File, req.LogFile} {
		if inside(workspaceRoot, p) {
			return fmt.Errorf("terminal_sandbox: this box cannot be recorded: the recording would sit inside the box's own workspace.%s", recordOffHint)
		}
	}
	if err := os.MkdirAll(filepath.Dir(req.File), 0o700); err != nil {
		return fmt.Errorf("terminal_sandbox: this box cannot be recorded: the recording's folder cannot be made (%w).%s", err, recordOffHint)
	}
	for _, p := range []string{req.File, req.LogFile} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("terminal_sandbox: this box cannot be recorded: %s already exists.%s", filepath.Base(p), recordOffHint)
		}
	}
	// Whether the holder can start on this machine is asked before the launch, by
	// the dashboard (sandboxHolder.ProbeRecording), so the person can choose to
	// run without a recording; a holder that still fails to start fails the
	// launch with its own message.
	return nil
}

// resolveRecordFolder brings the folder the recording lives in to its canonical
// path (symbolic links resolved), the way the observer folder the plan compares
// it with already is, so a home folder reached through a link is not refused for
// looking elsewhere. It changes nothing when the folder cannot be made or read:
// the checks that follow refuse it with their own words.
func resolveRecordFolder(spec *termsvc.RecordSpec) {
	dir := filepath.Dir(spec.File)
	if !filepath.IsAbs(dir) || filepath.Dir(spec.LogFile) != dir {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return
	}
	spec.File = filepath.Join(real, filepath.Base(spec.File))
	spec.LogFile = filepath.Join(real, filepath.Base(spec.LogFile))
}

// recordRequestOf is the plan's request for a launch's spec (nil for none).
func recordRequestOf(spec *termsvc.RecordSpec) sandbox.RecordRequest {
	return sandbox.RecordRequest{File: spec.File, LogFile: spec.LogFile, Run: spec.Run, Ports: append([]int(nil), spec.Ports...), CapBytes: spec.CapBytes}
}

// inside reports whether path is dir or below it (lexically; both are clean
// absolute paths, as the plan's validation requires).
func inside(dir, path string) bool {
	if dir == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
