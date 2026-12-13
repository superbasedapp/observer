//go:build !sbo_omit_security && !sbo_omit_security_scan_opengrep && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secengine"
	"github.com/marmutapp/superbased-observer/internal/secrulepack"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/opengrep"
)

// security_assess_box_opengrep.go runs the existing Opengrep driver inside the box
// (step sast). The driver is the one `observer security code scan` uses, unchanged:
// its flags, caps, canary self-test and exit-code table are kept; only its runner is
// the box's (internal/boxexec). The binary is the pinned one this machine installed
// and verified, uploaded and re-hashed in the box; the rule pack is the signed one
// this machine loaded, uploaded the same way. The box has no network, so nothing is
// fetched there.
//
// Ported from the fork's security_assess_box_opengrep.go (031ca23e38). Changes: the
// step is registered through the build-tagged boxScanEngines table as the fork did,
// the shared file hash replaces the local one, and a platform that is not the pinned
// linux/amd64 build reads as driver_unverified (nothing is uploaded) as before; the
// taint pass is not run in a box (the driver's Stat is nil, which the driver reports
// as a skipped pass) and the result says so.

// boxOpengrepIn is what one SAST step needs from the machine.
type boxOpengrepIn struct {
	// Installed is the path of the engine this machine installed and verified; ""
	// reads as not installed.
	Installed string
	Pack      *secrulepack.Pack
	Managed   bool
	Manifest  *secengine.ManifestPins
	Jobs      int
}

// boxOpengrepDirs are the opengrep run's directory names in the box.
func (s *boxSession) boxOpengrepDirs() (pack, cache, out string) {
	return s.L.Pack, path.Join(s.L.Cache, "opengrep"), path.Join(s.L.Out, "opengrep")
}

// prepareOpengrep verifies the engine against its pin on this machine, then uploads
// it and the rule pack. Nothing is uploaded for an engine no pin vouches for.
func (s *boxSession) prepareOpengrep(ctx context.Context, in boxOpengrepIn) error {
	if in.Installed == "" || in.Pack == nil {
		return errBoxNotInstalled
	}
	sum, err := fileSHA256Of(in.Installed)
	if err != nil {
		return fmt.Errorf("%w: %w", errBoxNotInstalled, err)
	}
	d := secengine.Decide(secengine.Input{GOOS: "linux", GOARCH: "amd64", Digest: sum, Managed: in.Managed, Manifest: in.Manifest, Tree: secengine.TreeNone})
	if d.Status != secengine.StatusVerified {
		return errBoxEngineUnpinned
	}
	if err := s.uploadTool(ctx, in.Installed, path.Join(s.L.Bin, "opengrep"), sum, 0o755); err != nil {
		return err
	}
	packDir, cache, out := s.boxOpengrepDirs()
	if err := s.uploadBytes(ctx, packDir, in.Pack.Files()); err != nil {
		return fmt.Errorf("the rule pack could not be put in the box: %w", err)
	}
	return s.mkdirs(ctx, cache, out)
}

// opengrepEnv is the driver's environment for a scan in this box.
func (s *boxSession) opengrepEnv(in boxOpengrepIn) opengrep.Env {
	packDir, cache, out := s.boxOpengrepDirs()
	return opengrep.Env{
		Runner: s.Runner, Isolate: s.isolate, IsolatedRunner: s.isolatedRunner(),
		Pack: in.Pack, PackDir: packDir, CacheDir: cache, OutDir: out,
		Managed: in.Managed, Manifest: in.Manifest,
		// The box's unpacked tree is not checked against a record: the binary's
		// digest is the root, and the box is deleted after the run.
		State:    nil,
		ReadFile: s.readFile,
		Jobs:     in.Jobs, GOOS: "linux", GOARCH: "amd64",
		Installed: path.Join(s.L.Bin, "opengrep"),
		Now:       time.Now,
		// The box assessment keeps every finding: the driver's own cap on how many
		// results of one scan it decodes and maps is lifted here (and only here). The
		// scan's output is still bounded by the run's stdout cap, and a scan whose
		// output does not fit ends unknown, never with some of its results.
		KeepAllResults: true,
	}
}

// scanOpengrep runs the driver over the uploaded tree. localRoot is the project's
// root on this machine, which findings are keyed on.
func (s *boxSession) scanOpengrep(ctx context.Context, in boxOpengrepIn, localRoot string) (secscan.Result, opengrep.Scanned, error) {
	return opengrep.New(s.opengrepEnv(in)).ScanFiles(ctx, secscan.Target{ProjectRoot: localRoot, CheckoutRoot: s.L.Src})
}

// ---- the seam's step ----

func init() {
	boxScanEngines[string(secassess.BoxSAST)] = boxScanEngine{avail: (*boxWire).opengrepAvail, run: boxRunOpengrep}
}

// opengrepIn gathers what one SAST step needs from this machine: the installed
// engine, the rule pack and whether the org's pins hold. A refusal is the closed
// code the step reports with one sentence.
func (w *boxWire) opengrepIn(cfg config.Config) (boxOpengrepIn, string, string) {
	if !codeScanSelected(componentSnapshotForConfig(cfg)) {
		return boxOpengrepIn{}, "not_installed", "Opengrep's component is not selected on this machine (observer components status)."
	}
	installed := codeInstalledPath()
	if fi, err := os.Lstat(installed); installed == "" || err != nil || !fi.Mode().IsRegular() {
		return boxOpengrepIn{}, "not_installed", "Opengrep is not installed on this machine (observer security code install)."
	}
	resolved, err := config.ResolveGlobalPath(w.configPath)
	if err != nil {
		return boxOpengrepIn{}, "not_installed", "Opengrep's settings could not be read."
	}
	cs := codeRulesStore(resolved)
	pack, err := loadCodePack(cs, codeRulesTrust())
	if err != nil {
		return boxOpengrepIn{}, "not_installed", "The rule pack on this machine does not validate."
	}
	in := boxOpengrepIn{Installed: installed, Pack: pack.Pack, Manifest: loadEngineManifest(cs, codeRulesTrust()), Jobs: 1}
	in.Managed = w.managed != nil && w.managed()
	return in, "", ""
}

// opengrepAvail is the plan's word for the step. When the component is selected and
// the program is missing, the code rules' guided install is named, on a machine whose
// own build is the one a box runs.
func (w *boxWire) opengrepAvail(cfg config.Config) dashapi.BoxEngineFact {
	if _, code, why := w.opengrepIn(cfg); code != "" {
		f := dashapi.BoxEngineFact{Code: code, Reason: why}
		installed := codeInstalledPath()
		fi, err := os.Lstat(installed)
		if boxHostIsBoxBuild() && codeScanSelected(componentSnapshotForConfig(cfg)) && (installed == "" || err != nil || !fi.Mode().IsRegular()) {
			f.Install = dashapi.BoxInstallOpengrep
			f.Reason = "Opengrep is not installed on this machine. Install it here, or with observer security code install."
		}
		return f
	}
	return dashapi.BoxEngineFact{Available: true}
}

// boxRunOpengrep runs the existing driver over the tree in the box and returns what
// it said.
func boxRunOpengrep(ctx context.Context, r *assessBoxRun, s *boxSession) dashapi.BoxStepRaw {
	in, code, _ := r.w.opengrepIn(r.cfg)
	if code != "" {
		return boxNotRun("sast", code)
	}
	if err := s.prepareOpengrep(ctx, in); err != nil {
		reason := "upload_failed"
		switch {
		case errors.Is(err, errBoxEngineUnpinned):
			reason = "driver_unverified"
		case errors.Is(err, errBoxNotInstalled):
			reason = "not_installed"
		}
		return boxNotRun("sast", reason)
	}
	start := time.Now()
	res, scanned, err := s.scanOpengrep(ctx, in, r.root)
	return r.opengrepStep(res, scanned, err, time.Since(start))
}

// opengrepStep builds the code-rules step as the seam carries it from what the driver said
// (res, scanned and scanErr are the driver's own answer, took how long it ran). It reads the
// run's upload manifest and nonce, so the copied count and the daemon's sample are the run's
// own; it does no I/O, which is what lets a test pin each of them.
func (r *assessBoxRun) opengrepStep(res secscan.Result, scanned opengrep.Scanned, scanErr error, took time.Duration) dashapi.BoxStepRaw {
	raw := dashapi.BoxStepRaw{
		Step: "sast", Ran: true, EngineOutcome: string(res.Coverage.Outcome), EngineReason: res.Coverage.Reason,
		EngineCanary: scanned.Canary, Engine: "Opengrep", Version: res.Engine.Version, Digest: res.Engine.Digest,
		Files: res.Coverage.FilesScanned, Seconds: int(took.Seconds()), Notes: res.Coverage.Notes,
		// The project's files the plan copied into the box (the manifest the upload was
		// built from, which uploadTree checked the box holds exactly). The program's own
		// count above is how many of them it looked at; a file in a language the rules do
		// not cover is copied and not looked at.
		Copied: len(r.m.Files),
	}
	if scanErr != nil && raw.EngineOutcome == "" {
		raw.EngineOutcome, raw.EngineReason = "failed", "engine_failed"
	}
	for _, f := range res.Findings {
		raw.Findings = append(raw.Findings, boxFindingOf("sast", "opengrep", f))
	}
	cov := res.Coverage
	if sample, ok := secassess.BoxCanaryFor(secassess.BoxSAST, r.in.Nonce); ok {
		cov = withoutDaemonSample(&raw, cov, scanned.Files, sample)
	}
	addOpengrepCoverage(&raw, cov)
	return raw
}

// withoutDaemonSample takes the daemon's own per-run sample out of the counts of the files
// the program read. The sample is planted in the copy after the upload, so the driver, which
// knows only its own self-test file, counts it as one of the project's files: left in, a
// project of 40 files reads "41 files" and a step that read every file reads one more than
// the project holds. When the program reported the sample as not read in full, the sample is
// taken out of the skipped list (the step's given count, files read plus files not read in
// full, then stays the project's). Otherwise one is subtracted from raw.Files when the
// sample was read: either readFiles names it, or, with no list, the sample came back flagged
// (sampleFlagged). It returns the coverage to put beside the step; raw.Files must already
// hold the driver's count.
//
// readFiles is the driver's list of files it read in full. In the box it is always empty:
// ScanFiles drops that list whenever the run's directory is not the target's ProjectRoot
// (a scan of another checkout of the project says nothing about the project's own files),
// and the box's run is of its own copy under the box's home while the target's root is the
// project on this machine. So in the box the count is corrected through the not-read-in-full
// list (the sample reported as an error) or through sampleFlagged, never through readFiles;
// the list operand covers only a driver that keeps the list. With no list and a sample that
// did not come back flagged the count stays as the driver gave it, and the step is then
// unknown (the daemon's sample is missing), which shows no "the program read N".
func withoutDaemonSample(raw *dashapi.BoxStepRaw, cov secscan.Coverage, readFiles []string, sample secassess.BoxCanarySpec) secscan.Coverage {
	reported := false
	var kept []secscan.Skip
	for _, sk := range cov.Skipped {
		if sk.Path == sample.File && sk.Reason == opengrep.SkipPartiallyParsed {
			reported = true
			continue
		}
		kept = append(kept, sk)
	}
	if reported {
		cov.Skipped = kept
		return cov
	}
	read := slices.Contains(readFiles, sample.File) || (len(readFiles) == 0 && sampleFlagged(raw.Findings, sample))
	if read && raw.Files > 0 {
		raw.Files--
	}
	return cov
}

// addOpengrepCoverage puts what the run's coverage says beside the step: the notes for
// report.md and, as data, how many files the program was given and did not read in full
// (Files read of FilesGiven, Skipped by closed reason), which the run row words as
// "no findings reported in N of M files". raw.Files must already hold the files the
// program read in full.
func addOpengrepCoverage(raw *dashapi.BoxStepRaw, cov secscan.Coverage) {
	if cov.Truncated {
		// With every result kept (Env.KeepAllResults) this is a result the program
		// printed that could not be read; an output over the stdout cap is a failed
		// run that keeps none of its results, never this.
		raw.Notes = append(raw.Notes, "some results in the program's output could not be read, so the findings below may not be all it found")
	}
	partial, refused := opengrepSkips(cov.Skipped)
	if partial > 0 {
		// The files the program reported (read in full, or not): the step's own
		// count of what it was given. A file with no rule for its language is in
		// neither, so the project's upload count would claim files "not read" that
		// no rule applies to.
		raw.FilesGiven = raw.Files + partial
		raw.Skipped = secassess.BoxCleanSkipped(map[string]int{secassess.BoxSkipPartial: partial})
		raw.Notes = append(raw.Notes, fmt.Sprintf("%d files were not read in full by the program", partial))
	}
	if refused > 0 {
		raw.Notes = append(raw.Notes, fmt.Sprintf("%d results in the program's output were refused (a rule id or a place the import does not take), so the findings below may not be all it found", refused))
	}
}

// opengrepSkips splits a run's skips into the files the program did not read in full
// (the only skip that names a file) and the results its output held that were refused
// for their rule id or place (counted as results, not files).
func opengrepSkips(skips []secscan.Skip) (partial, refused int) {
	for _, sk := range skips {
		if sk.Reason == opengrep.SkipPartiallyParsed {
			partial++
		} else {
			refused++
		}
	}
	return partial, refused
}

// sampleFlagged says one of the step's findings is the daemon's sample coming back (a finding
// in its file from one of its rules), which is how the daemon knows the program scanned it.
func sampleFlagged(fs []dashapi.BoxFinding, sample secassess.BoxCanarySpec) bool {
	for _, f := range fs {
		if sample.Hit(f.Path, f.RuleID) {
			return true
		}
	}
	return false
}
