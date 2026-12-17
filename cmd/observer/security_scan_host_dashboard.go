//go:build !sbo_omit_security && !sbo_omit_security_deps && !sbo_omit_security_scan_scalibr && !sbo_omit_security_scan_os && !sbo_omit_security_scan_host

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secfix"
	"github.com/marmutapp/superbased-observer/internal/sechost"
)

// security_scan_host_dashboard.go is the Infrastructure security page's
// Hosts card seam (dashapi.SecurityHosts): the same scan as `observer
// security scan host`, started by the person on the page (a CapabilityLocal
// route behind the confirm token; guard rule R-165 keeps agents off it).
// ssh runs in batch mode: the dashboard has no terminal to prompt in, so a
// host that needs a password or an unknown host key reads "not reachable".

func securityHostsDash(configPath string) *dashapi.SecurityHosts {
	selected := func() bool {
		cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
		if err != nil {
			return false
		}
		snap := componentSnapshotForConfig(cfg)
		for _, id := range []string{hostComponent, imageComponent} {
			if !securitySelected(snap, id) {
				return false
			}
		}
		return true
	}
	return &dashapi.SecurityHosts{
		State: func(context.Context) dashapi.HostState {
			st := dashapi.HostState{Compiled: true, Selected: selected(), Distributions: hostDistributions(), FolderCommand: sechost.FolderCommand}
			st.Fixes = hostFixes(loadSecFixEnvAt(configPath))
			return st
		},
		Scan: func(ctx context.Context, req dashapi.HostScanRequest) (dashapi.HostScanResult, error) {
			tgt, err := hostTargetOf(req)
			if err != nil {
				return dashapi.HostScanResult{}, err
			}
			e, err := openDepsScanEnv(ctx, configPath)
			if err != nil {
				return dashapi.HostScanResult{}, err
			}
			defer e.cleanup()
			if err := requireHostScanSelected(e); err != nil {
				return dashapi.HostScanResult{}, fmt.Errorf("%w: %w", dashapi.ErrHostNotSelected, err)
			}
			rep, err := e.scanHost(ctx, tgt, false, nil)
			if errors.Is(err, errDepsScanBusy) {
				return dashapi.HostScanResult{}, fmt.Errorf("%w: %w", dashapi.ErrHostBusy, err)
			}
			if err != nil {
				return dashapi.HostScanResult{}, err
			}
			out := hostScanResultOf(rep)
			// A reason with its own action (Download again) shows only that: the
			// fix table's "Scan again" would not help there.
			if out.Reason != "" && out.Action == "" && out.Outcome != "clean" && out.Outcome != "findings" {
				f := loadSecFixEnvAt(configPath).fix(secfix.Hosts, out.Reason, secfix.Params{Host: req.SSH})
				out.Fix = &f
			}
			return out, nil
		},
	}
}

// hostTargetOf checks the page's request: an SSH alias of the safe shape,
// or a folder that exists.
func hostTargetOf(req dashapi.HostScanRequest) (hostTarget, error) {
	switch req.Target {
	case hostTargetLocal:
		return hostTarget{Kind: hostTargetLocal}, nil
	case hostTargetSSH:
		if err := sechost.CheckAlias(req.SSH); err != nil {
			return hostTarget{}, fmt.Errorf("%w: %w", dashapi.ErrHostBadTarget, err)
		}
		return hostTarget{Kind: hostTargetSSH, SSH: req.SSH, Batch: true}, nil
	case hostTargetFolder:
		if req.Folder == "" || !filepath.IsAbs(req.Folder) {
			return hostTarget{}, fmt.Errorf("%w: name the folder by its full path", dashapi.ErrHostBadTarget)
		}
		if _, err := os.Stat(req.Folder); err != nil { //nolint:gosec // G703: the folder the person typed on the local page
			return hostTarget{}, fmt.Errorf("%w: %w", dashapi.ErrHostBadTarget, err)
		}
		return hostTarget{Kind: hostTargetFolder, Folder: filepath.Clean(req.Folder)}, nil
	}
	return hostTarget{}, fmt.Errorf("%w: unknown target %q", dashapi.ErrHostBadTarget, req.Target)
}

func hostScanResultOf(rep hostScanReport) dashapi.HostScanResult {
	cov := rep.Result.Coverage
	out := dashapi.HostScanResult{
		RootHash: rep.RootHash, Label: rep.Host, Release: rep.Release, Kernel: rep.Kernel,
		Outcome: string(cov.Outcome), Reason: cov.Reason, Findings: len(rep.Result.Findings),
		New: rep.New, Closed: rep.Closed, Notes: append([]string(nil), cov.Notes...),
	}
	out.FixNow, out.NoFix = fixCounts(rep.Result.Findings)
	// The inner reason (why the release was not checked, or only partly)
	// is the one a person can act on; the run-level one ("no ecosystem
	// scanned", "partial coverage") only says that it happened.
	for _, s := range cov.Skipped {
		if s.Reason != "" {
			out.Reason = s.Reason
			break
		}
	}
	if out.Reason != "" {
		out.ReasonText = hostReasonText(out.Reason)
		out.Action = hostReasonAction(out.Reason)
		out.DownloadAgain = out.Action == hostDownloadAgain
	}
	if rep.SSHError != "" {
		out.Notes = append(out.Notes, "ssh said: "+rep.SSHError)
	}
	if d := rep.Database; d != nil {
		out.Database = &dashapi.HostDatabase{Release: d.Release, File: d.File, Source: d.Source, Help: d.Help, Accept: d.Accept}
	}
	return out
}

// hostFixes are the Hosts card's reasons: host scanning and the OS package
// check it needs (turning host scanning on brings the check with it), and
// an ssh command missing on this machine.
func hostFixes(fx secFixEnv) []dashapi.Fix {
	out := []dashapi.Fix{}
	if f := fx.componentFix(secfix.Hosts, hostComponent, secfix.HostsOff, secfix.HostsOrgBlocked); f != nil {
		out = append(out, *f)
	} else if f := fx.componentFix(secfix.Hosts, imageComponent, secfix.HostOSCheckOff, secfix.HostOSCheckOrgBlocked); f != nil {
		out = append(out, *f)
	}
	if _, err := exec.LookPath(hostSSHProgram); err != nil {
		out = append(out, fx.fix(secfix.Hosts, secfix.HostNoSSHClient, secfix.Params{}))
	}
	return out
}
