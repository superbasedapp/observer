//go:build !sbo_omit_security && !sbo_omit_security_scan_opengrep && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/opengrep"
)

// TestBoxOpengrepEnvKeepsEveryResult: the box assessment's scan is built with the driver's
// result cap lifted, because the box keeps every finding. A scan the operator starts on
// the project (`observer security code scan`, the dashboard's Scan now) builds its own
// environment and keeps the cap it always had; this env is the box's alone.
func TestBoxOpengrepEnvKeepsEveryResult(t *testing.T) {
	s := &boxSession{}
	if env := s.opengrepEnv(boxOpengrepIn{}); !env.KeepAllResults {
		t.Fatal("the box's scan keeps the driver's result cap, so a box run of more than 1000 results would lose some")
	}
}

// TestBoxOpengrepStepCountsTheFilesTheProgramDidNotReadInFull: the files the program reported
// an error for (a parse error, a timeout on one file) are the step's skipped count: it was given
// the files it read in full and those, so its status reads "no findings reported in 38 of 40
// files". A result of the program's output that the import refused is a result, not a file,
// and never counts as one.
func TestBoxOpengrepStepCountsTheFilesTheProgramDidNotReadInFull(t *testing.T) {
	raw := dashapi.BoxStepRaw{Step: "sast", Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "Opengrep", Files: 38}
	addOpengrepCoverage(&raw, secscan.Coverage{FilesScanned: 38, Skipped: []secscan.Skip{
		{Path: "a.py", Reason: opengrep.SkipPartiallyParsed},
		{Path: "b.py", Reason: opengrep.SkipPartiallyParsed},
		{Reason: "bad_rule_id"},
		{Reason: "outside_project_root"},
		{Reason: "outside_project_root"},
	}})
	if raw.FilesGiven != 40 || raw.Files != 38 {
		t.Fatalf("read %d of %d files, want 38 of 40", raw.Files, raw.FilesGiven)
	}
	if want := map[string]int{secassess.BoxSkipPartial: 2}; !reflect.DeepEqual(raw.Skipped, want) {
		t.Fatalf("skipped = %v, want %v", raw.Skipped, want)
	}
	if len(raw.Notes) != 2 || raw.Notes[0] != "2 files were not read in full by the program" {
		t.Fatalf("notes = %q, want the files note first and a results note", raw.Notes)
	}
	res := secassess.BoxAssemble(secassess.BoxAssembleIn{
		Raw: []secassess.BoxStepRaw{{
			Step: secassess.BoxSAST, Ran: true, EngineOutcome: "clean", EngineCanary: true, Files: raw.Files, FilesGiven: raw.FilesGiven,
			Skipped: raw.Skipped, Findings: []secassess.BoxFinding{{Step: secassess.BoxSAST, RuleID: "python.eval-request-input", Path: "observer-canary-" + boxSecretsTestNonce + "/probe.py", Level: "warning", Line: 6}},
		}},
		Nonce: boxSecretsTestNonce,
	})[0]
	if got := secassess.BoxStatusWords(res); got != "no findings reported in 38 of 40 files" {
		t.Fatalf("words = %q (status %q, %q)", got, res.Status, res.Reason)
	}
}

// TestBoxOpengrepStepThatReadEveryFileAddsNoCount: with nothing skipped the step carries no
// given count, so its status reads as it always did.
func TestBoxOpengrepStepThatReadEveryFileAddsNoCount(t *testing.T) {
	raw := dashapi.BoxStepRaw{Step: "sast", Ran: true, Files: 40}
	addOpengrepCoverage(&raw, secscan.Coverage{FilesScanned: 40})
	if raw.FilesGiven != 0 || raw.Skipped != nil || len(raw.Notes) != 0 {
		t.Fatalf("raw = %+v, want no given count, no skipped and no notes", raw)
	}
}

// TestBoxOutputCapWordsNameTheRealBound: the sentence of the closed reason output_cap names the number
// the Opengrep driver really stops at, and the box's reason string is the driver's own. The pure
// secassess package may not import the driver, so this test is what holds the two together.
func TestBoxOutputCapWordsNameTheRealBound(t *testing.T) {
	if secassess.BoxReasonOutputCap != opengrep.ReasonOutputCap {
		t.Fatalf("the box reason %q is not the driver's %q", secassess.BoxReasonOutputCap, opengrep.ReasonOutputCap)
	}
	for _, mode := range []opengrep.Mode{opengrep.ModeFull, opengrep.ModeFiles, opengrep.ModeDiff} {
		const mib = 1 << 20
		bound := opengrep.LimitsFor(mode, 1).StdoutBytes / mib
		if want := strconv.FormatInt(bound, 10) + " MiB"; !strings.Contains(secassess.BoxReasonWords(secassess.BoxReasonOutputCap), want) {
			t.Errorf("mode %v: the driver stops at %s of output, the words are %q", mode, want, secassess.BoxReasonWords(secassess.BoxReasonOutputCap))
		}
	}
}

// TestBoxOpengrepCountLeavesTheDaemonSampleOut: the daemon plants its own per-run sample in the copy,
// so the driver counts it as one of the project's files. The step's counts are the project's: a
// project of two files the program read reads "2 files", never 3, and the files given (read plus
// not read in full) leave the sample out too. The program's JSON copy is parsed by the driver's own
// parser, so the +1 is the real one.
func TestBoxOpengrepCountLeavesTheDaemonSampleOut(t *testing.T) {
	const nonce = "0123456789abcdef"
	sample, ok := secassess.BoxCanaryFor(secassess.BoxSAST, nonce)
	if !ok {
		t.Fatal("no sample for the sast step")
	}
	flagged := []dashapi.BoxFinding{{Step: "sast", RuleID: "python.eval-request-input", Path: sample.File, Line: 6}}
	cases := []struct {
		name      string
		scanned   []string // the paths the program reports it scanned
		errored   []string // the paths the program reports an error for
		dropList  bool     // the driver dropped its list of read files after it took the count
		findings  []dashapi.BoxFinding
		wantFiles int
		wantGiven int
		wantNotes int
		want      map[string]int
	}{
		{name: "the sample is read in full", scanned: []string{"a.py", "b.py", sample.File}, findings: flagged, wantFiles: 2},
		{name: "the sample is read in full beside a file not read in full", scanned: []string{"a.py", "b.py", "c.py", sample.File}, errored: []string{"c.py"}, findings: flagged, wantFiles: 2, wantGiven: 3, wantNotes: 1, want: map[string]int{secassess.BoxSkipPartial: 1}},
		{name: "the driver dropped its list and the sample came back flagged", scanned: []string{"a.py", "b.py", sample.File}, dropList: true, findings: flagged, wantFiles: 2},
		{name: "the driver dropped its list and the sample did not come back", scanned: []string{"a.py", "b.py", sample.File}, dropList: true, wantFiles: 3},
		{name: "the program did not scan the sample", scanned: []string{"a.py", "b.py"}, wantFiles: 2},
		{name: "the program reported an error for the sample", scanned: []string{"a.py", "b.py", sample.File}, errored: []string{sample.File}, findings: flagged, wantFiles: 2},
		{name: "the program reported an error for the sample and a project file", scanned: []string{"a.py", "b.py", "c.py", sample.File}, errored: []string{sample.File, "c.py"}, findings: flagged, wantFiles: 2, wantGiven: 3, wantNotes: 1, want: map[string]int{secassess.BoxSkipPartial: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errs := make([]map[string]any, 0, len(tc.errored))
			for _, p := range tc.errored {
				errs = append(errs, map[string]any{"path": p})
			}
			b, err := json.Marshal(map[string]any{"paths": map[string]any{"scanned": tc.scanned}, "errors": errs})
			if err != nil {
				t.Fatal(err)
			}
			got, err := opengrep.ParseJSONCopy(b, "", "")
			if err != nil {
				t.Fatal(err)
			}
			// What the driver does with the parse: the count is taken from the list of files read in
			// full and each file reported as an error is a skip.
			cov := secscan.Coverage{FilesScanned: len(got.Files)}
			for _, p := range got.Partial {
				cov.Skipped = append(cov.Skipped, secscan.Skip{Path: p, Reason: opengrep.SkipPartiallyParsed})
			}
			readFiles := got.Files
			if tc.dropList {
				readFiles = nil
			}
			raw := dashapi.BoxStepRaw{Step: "sast", Ran: true, Files: cov.FilesScanned, Findings: tc.findings}
			addOpengrepCoverage(&raw, withoutDaemonSample(&raw, cov, readFiles, sample))
			if raw.Files != tc.wantFiles || raw.FilesGiven != tc.wantGiven {
				t.Fatalf("read %d of %d files, want %d of %d", raw.Files, raw.FilesGiven, tc.wantFiles, tc.wantGiven)
			}
			if !reflect.DeepEqual(raw.Skipped, tc.want) {
				t.Errorf("skipped = %v, want %v", raw.Skipped, tc.want)
			}
			if len(raw.Notes) != tc.wantNotes {
				t.Errorf("notes = %q, want %d", raw.Notes, tc.wantNotes)
			}
		})
	}
	t.Run("a step that read no file keeps a zero count", func(t *testing.T) {
		raw := dashapi.BoxStepRaw{Step: "sast", Ran: true, Files: 0, Findings: flagged}
		withoutDaemonSample(&raw, secscan.Coverage{}, nil, sample)
		if raw.Files != 0 {
			t.Fatalf("files = %d, want 0", raw.Files)
		}
	})
}

// TestBoxOpengrepStepCarriesTheFilesCopied: the code-rules step carries the length of the run's
// upload manifest as the files copied, whatever the program said, so the status can read "the
// program read 41 files, 120 were copied". The count must survive a scan that read part of the
// copy, a scan the program was stopped in (nothing read, no finding), a driver that failed with no
// outcome of its own, and a copy of no files; the program's own count and the daemon's sample are
// not part of it.
func TestBoxOpengrepStepCarriesTheFilesCopied(t *testing.T) {
	const nonce = "0123456789abcdef"
	sample, ok := secassess.BoxCanaryFor(secassess.BoxSAST, nonce)
	if !ok {
		t.Fatal("no sample for the sast step")
	}
	manifest := func(n int) sandboxremote.Manifest {
		files := make([]sandboxremote.ManifestFile, n)
		for i := range files {
			files[i] = sandboxremote.ManifestFile{Path: fmt.Sprintf("src/f%03d.py", i), Size: 10}
		}
		return sandboxremote.Manifest{Files: files, Count: n}
	}
	flagged := func(path, rule string) secfinding.Finding {
		return secfinding.Finding{Rule: secfinding.Rule{ID: rule}, Location: secfinding.Location{RelPath: path, StartLine: 6}, Severity: policy.FindingSeverityHigh}
	}
	cases := []struct {
		name       string
		copied     int
		res        secscan.Result
		err        error
		wantStatus string
		wantReason string
		wantFiles  int
		wantCopied int
		wantFound  int
	}{
		{
			name: "a scan that read 41 of 120 files beside the sample", copied: 120,
			res: secscan.Result{
				Coverage: secscan.Coverage{Outcome: secscan.OutcomeFindings, FilesScanned: 42},
				Findings: []secfinding.Finding{flagged(sample.File, "python.eval-request-input"), flagged("src/f001.py", "python.sql-string-concat")},
			},
			wantStatus: "findings", wantFiles: 41, wantCopied: 120, wantFound: 2,
		},
		{
			name: "a clean scan of a small copy", copied: 3,
			res:        secscan.Result{Coverage: secscan.Coverage{Outcome: secscan.OutcomeClean, FilesScanned: 3}},
			wantStatus: "clean", wantFiles: 3, wantCopied: 3,
		},
		{
			name: "a program stopped for its output", copied: 120,
			res:        secscan.Result{Coverage: secscan.Coverage{Outcome: secscan.OutcomeFailed, Reason: opengrep.ReasonOutputCap}},
			wantStatus: "failed", wantReason: opengrep.ReasonOutputCap, wantCopied: 120,
		},
		{
			name: "a driver that failed with no outcome of its own", copied: 120, err: errors.New("the run could not start"),
			wantStatus: "failed", wantReason: "engine_failed", wantCopied: 120,
		},
		{
			name: "a copy of no files", copied: 0,
			res:        secscan.Result{Coverage: secscan.Coverage{Outcome: secscan.OutcomeClean}},
			wantStatus: "clean",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &assessBoxRun{m: manifest(tc.copied), in: dashapi.BoxRunIn{Nonce: nonce}}
			raw := r.opengrepStep(tc.res, opengrep.Scanned{}, tc.err, 3*time.Second)
			if raw.Copied != tc.wantCopied {
				t.Errorf("copied = %d, want %d (the upload manifest holds %d files)", raw.Copied, tc.wantCopied, tc.copied)
			}
			if raw.Step != "sast" || !raw.Ran || raw.Seconds != 3 {
				t.Errorf("step %q ran %v for %d s, want sast, ran, 3", raw.Step, raw.Ran, raw.Seconds)
			}
			if raw.EngineOutcome != tc.wantStatus || raw.EngineReason != tc.wantReason {
				t.Errorf("outcome %q reason %q, want %q %q", raw.EngineOutcome, raw.EngineReason, tc.wantStatus, tc.wantReason)
			}
			if raw.Files != tc.wantFiles {
				t.Errorf("files read = %d, want %d (the daemon's sample is not one of the project's files)", raw.Files, tc.wantFiles)
			}
			if len(raw.Findings) != tc.wantFound {
				t.Errorf("%d findings, want %d", len(raw.Findings), tc.wantFound)
			}
		})
	}
}
