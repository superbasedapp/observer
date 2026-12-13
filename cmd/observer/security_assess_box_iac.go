//go:build !sbo_omit_security && !sbo_omit_security_scan_trivy && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	extrunhost "github.com/marmutapp/superbased-observer/internal/extrun/host"
	"github.com/marmutapp/superbased-observer/internal/secengine"
	"github.com/marmutapp/superbased-observer/internal/seciac"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/toolresolve"
)

// security_assess_box_iac.go runs the existing Trivy driver inside the box (Q4, step
// iac). The driver is the one `observer security code iac scan` uses, unchanged: its
// flags (--skip-check-update, memory cache backend, no repository config), caps,
// canary self-test and exit-code table are kept; only its runner is the box's
// (internal/boxexec), and the box is the isolation Trivy's Terraform module path
// needs (the scan box has no network). The checks are built into the program, so
// nothing but the program goes to the box.
//
// The program is the pinned build this machine already has (its own guided install,
// or the one on PATH), decided here by the same table the local scan uses (a verified
// pin, the guided install's record or the org manifest) before it is sent, and decided
// again by the driver in the box from the digest the box computes. KICS has no release
// binaries and a queries tree to keep checked, so it stays a local scanner.

// boxIaCIn is what one infrastructure step needs from the machine.
type boxIaCIn struct {
	// Installed is the path of Trivy on this machine; Digest its sha256.
	Installed string
	Digest    string
	Managed   bool
	Manifest  *seciac.ManifestPins
	Record    *seciac.InstallRecord
	Revoked   []string
}

// boxIaCDirs are the Trivy run's directory names in the box.
func (s *boxSession) boxIaCDirs() (cache, out, canary string) {
	return path.Join(s.L.Cache, "trivy"), path.Join(s.L.Out, "trivy"), path.Join(s.L.Root, "iac-canary")
}

// prepareIaC sends the program and the canary project. Nothing is sent for a program
// the decision table does not verify.
func (s *boxSession) prepareIaC(ctx context.Context, in boxIaCIn) error {
	if in.Installed == "" {
		return errBoxNotInstalled
	}
	sum, err := fileSHA256Of(in.Installed)
	if err != nil || !strings.EqualFold(sum, in.Digest) {
		return errBoxEngineUnpinned
	}
	if boxIaCDecide(in, sum).Status != seciac.StatusVerified {
		return errBoxEngineUnpinned
	}
	if err := s.uploadTool(ctx, in.Installed, path.Join(s.L.Bin, "trivy"), sum, 0o755); err != nil {
		return err
	}
	cache, out, canary := s.boxIaCDirs()
	if err := s.mkdirs(ctx, boxIaCMakeDirs(cache, out)...); err != nil {
		return err
	}
	files := map[string][]byte{}
	for name, body := range seciac.CanaryFiles {
		files[name] = []byte(body)
	}
	if err := s.uploadBytes(ctx, canary, files); err != nil {
		return err
	}
	return s.uploadBytes(ctx, out, map[string][]byte{"empty-config.json": []byte("{}\n")})
}

// boxIaCMakeDirs are the directories the box needs before the driver starts: Trivy does not
// create the folder it writes its SARIF into, and the driver's self-test writes it into a
// "canary" folder of the output directory that nothing else makes in a box, so a box that
// lacked it ended the step as "engine crashed" (found live, Q4).
func boxIaCMakeDirs(cache, out string) []string {
	return []string{cache, out, path.Join(out, "canary")}
}

// boxIaCDecide is the local decision table over the program's digest, for the linux
// amd64 build a box runs.
func boxIaCDecide(in boxIaCIn, digest string) seciac.Decision {
	return seciac.Decide(seciac.Input{
		Engine: seciac.Trivy, GOOS: "linux", GOARCH: "amd64", Digest: digest, Managed: in.Managed,
		Manifest: in.Manifest, Installed: in.Record, Revoked: in.Revoked, Tree: secengine.TreeNone,
	})
}

// scanIaC runs the driver over the uploaded tree. localRoot is the project's root on
// this machine, which findings are keyed on.
func (s *boxSession) scanIaC(ctx context.Context, in boxIaCIn, localRoot string) (secscan.Result, error) {
	cache, out, canary := s.boxIaCDirs()
	env := seciac.Env{
		Engine: seciac.Trivy, Runner: s.Runner, Isolate: s.isolate, IsolatedRunner: s.isolatedRunner(),
		CacheDir: cache, OutDir: out, CanaryDir: canary,
		Installed: path.Join(s.L.Bin, "trivy"), InstallRecord: in.Record, Managed: in.Managed, Manifest: in.Manifest,
		// The box's unpacked state is not recorded: the self-test runs every assessment.
		State:    nil,
		ReadFile: func(p string, limit int64) ([]byte, error) { return s.readFile(p, limit) },
		GOOS:     "linux", GOARCH: "amd64", Now: time.Now,
	}
	return iacBindings[seciac.Trivy].newDriver(env).Scan(ctx, secscan.Target{ProjectRoot: localRoot, CheckoutRoot: s.L.Src})
}

// ---- the seam's step ----

func init() {
	boxScanEngines["iac"] = boxScanEngine{avail: (*boxWire).iacAvail, run: boxRunIaC}
}

// iacIn gathers what one infrastructure step needs from this machine. A refusal is the
// closed code the step reports.
func (w *boxWire) iacIn(cfg config.Config) (boxIaCIn, string, string) {
	if !iacSelected(componentSnapshotForConfig(cfg), seciac.Trivy) {
		return boxIaCIn{}, "not_installed", "Trivy's component is not selected on this machine (observer components status): add security.scan.trivy and security.code under [components]."
	}
	resolved, err := config.ResolveGlobalPath(w.configPath)
	if err != nil {
		return boxIaCIn{}, "not_installed", "Trivy's settings could not be read."
	}
	secDir := secposture.LayoutFor(resolved).Dir
	bin := iacInstalledPath(seciac.Trivy)
	if fi, err := os.Lstat(bin); err != nil || !fi.Mode().IsRegular() {
		e, _ := seciac.Lookup(seciac.Trivy)
		res := extrunhost.NewRunner(extrunhost.Options{}).Resolve(e.Spec())
		switch res.Verdict {
		case toolresolve.VerdictOK, toolresolve.VerdictOKOffPath, toolresolve.VerdictShadowed:
			bin = res.Bin
		default:
			bin = ""
		}
	}
	if bin == "" {
		return boxIaCIn{}, "not_installed", "Trivy is not installed on this machine (observer security iac install --engine trivy)."
	}
	sum, err := iacProbeHashes.hash(fileSHA256Of, os.Stat)(bin)
	if err != nil {
		return boxIaCIn{}, "not_installed", "Trivy on this machine could not be read."
	}
	in := boxIaCIn{Installed: bin, Digest: strings.ToLower(sum), Record: readIaCInstallRecord(secDir, seciac.Trivy)}
	in.Managed = w.managed != nil && w.managed()
	in.Manifest = loadIaCManifest(iacContentStore(resolved), iacTrust(), seciac.Trivy)
	if st, err := (iacStateStore{path: filepath.Join(secDir, fmt.Sprintf(iacStateFileFmt, seciac.Trivy))}).Load(); err == nil {
		in.Revoked = st.Revoked
	}
	if boxIaCDecide(in, in.Digest).Status != seciac.StatusVerified {
		return boxIaCIn{}, "driver_unverified", "Trivy on this machine is not a pinned linux amd64 build, the one a box can run, so it is not sent."
	}
	return in, "", ""
}

// iacAvail is the plan's word for the step. When the component is selected and the
// program is missing or not the pinned build, the IaC engines' guided install is
// named, on a machine whose own build is the one a box runs.
func (w *boxWire) iacAvail(cfg config.Config) dashapi.BoxEngineFact {
	if _, code, why := w.iacIn(cfg); code != "" {
		f := dashapi.BoxEngineFact{Code: code, Reason: why}
		if boxHostIsBoxBuild() && iacSelected(componentSnapshotForConfig(cfg), seciac.Trivy) && (code == "driver_unverified" || strings.HasPrefix(why, "Trivy is not installed")) {
			f.Install = dashapi.BoxInstallTrivy
			if code != "driver_unverified" {
				f.Reason = "Trivy is not installed on this machine. Install it here, or with observer security iac install --engine trivy."
			}
		}
		return f
	}
	return dashapi.BoxEngineFact{Available: true}
}

// boxIaCRaw turns the driver's result into what the seam carries. The engine's own
// self-test is the canary Dockerfile the driver scans first: it gives "clean" or
// "findings" only when that run reported a result at the canary.
func boxIaCRaw(res secscan.Result, err error, seconds int) dashapi.BoxStepRaw {
	cov := res.Coverage
	raw := dashapi.BoxStepRaw{
		Step: "iac", Ran: true, EngineOutcome: string(cov.Outcome), EngineReason: cov.Reason,
		EngineCanary: cov.Outcome == secscan.OutcomeClean || cov.Outcome == secscan.OutcomeFindings,
		Engine:       "Trivy", Version: res.Engine.Version, Digest: res.Engine.Digest,
		Files: cov.FilesScanned, Seconds: seconds, Notes: append([]string(nil), cov.Notes...),
	}
	if err != nil && raw.EngineOutcome == "" {
		raw.EngineOutcome, raw.EngineReason = "failed", "engine_failed"
	}
	for _, f := range res.Findings {
		raw.Findings = append(raw.Findings, boxFindingOf("iac", "trivy", f))
	}
	return raw
}

// boxRunIaC runs the existing driver over the tree in the box and returns what it said.
func boxRunIaC(ctx context.Context, r *assessBoxRun, s *boxSession) dashapi.BoxStepRaw {
	in, code, _ := r.w.iacIn(r.cfg)
	if code != "" {
		return boxNotRun("iac", code)
	}
	start := time.Now()
	if err := s.prepareIaC(ctx, in); err != nil {
		reason := "upload_failed"
		switch {
		case errors.Is(err, errBoxEngineUnpinned):
			reason = "driver_unverified"
		case errors.Is(err, errBoxNotInstalled):
			reason = "not_installed"
		}
		return boxNotRun("iac", reason)
	}
	res, err := s.scanIaC(ctx, in, r.root)
	return boxIaCRaw(res, err, int(time.Since(start).Seconds()))
}
