//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// security_assess_box_words_e2e_test.go: end to end, through the real launch route and run view,
// the words a box step's status reads in. The scan is a stub that hands over the step as the
// engine reported it (the real driver has its own tests); it names no scanner, so this file is
// built without the Opengrep component too.

// e2eStubScanOf is a scan step that returns what of makes of the run, for a step that must carry
// the run's own nonce (the daemon's sample finding).
func e2eStubScanOf(of func(*assessBoxRun) dashapi.BoxStepRaw) boxScanEngine {
	return boxScanEngine{
		avail: func(*boxWire, config.Config) dashapi.BoxEngineFact { return dashapi.BoxEngineFact{Available: true} },
		run:   func(_ context.Context, r *assessBoxRun, _ *boxSession) dashapi.BoxStepRaw { return of(r) },
	}
}

// e2eWordsRun runs one box assessment of the sast step alone with its scan stubbed to raw and
// returns the run's sast step as the run view words it, with the report and the findings file.
func e2eWordsRun(t *testing.T, raw dashapi.BoxStepRaw) (step e2eWordsStep, report string, sarifResults int) {
	t.Helper()
	return e2eWordsRunOf(t, func(*assessBoxRun) dashapi.BoxStepRaw { return raw })
}

// e2eWordsRunOf is e2eWordsRun for a step built from the run.
func e2eWordsRunOf(t *testing.T, of func(*assessBoxRun) dashapi.BoxStepRaw) (step e2eWordsStep, report string, sarifResults int) {
	t.Helper()
	e := newBoxE2E(t, "box_enabled = true\nbox_steps = [\"sast\"]\n", nil)
	saved := boxScanEngines["sast"]
	boxScanEngines["sast"] = e2eStubScanOf(of)
	t.Cleanup(func() { boxScanEngines["sast"] = saved })
	p := e.plan("")
	if !p.OK {
		t.Fatalf("plan = %+v", p)
	}
	if code, body := e.launch(p, true); code != http.StatusOK {
		t.Fatalf("launch = %d %s", code, body)
	}
	run := e.waitEnded(p.RunID)
	for _, r := range run.Box.Results {
		if r.Step == "sast" {
			step = e2eWordsStep{Status: r.Status, Reason: r.Reason, Findings: r.Findings, Words: r.Words, Files: r.Files, FilesGiven: r.FilesGiven, Copied: r.Copied}
		}
	}
	if step.Status == "" {
		t.Fatalf("no sast step in %+v", run.Box.Results)
	}
	// A run that lists no finding may write no findings file at all; that reads as no results.
	data, err := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(secassess.ResultPaths(p.RunID).SARIF)))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		t.Fatalf("findings.sarif: %v", err)
	default:
		var sarif struct {
			Runs []struct {
				Results []json.RawMessage `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(data, &sarif); err != nil {
			t.Fatalf("findings.sarif: %v", err)
		}
		for _, r := range sarif.Runs {
			sarifResults += len(r.Results)
		}
	}
	return step, string(e.runFolderFile(p.RunID, "report")), sarifResults
}

// e2eWordsStep is the part of a step the words tests read.
type e2eWordsStep struct {
	Status, Reason, Words       string
	Findings, Files, FilesGiven int
	Copied                      int
}

// TestBoxAssessmentE2EWordsOutputCapStepSaysSo: a program stopped for printing more than its output
// bound reads unknown with its own sentence on the run view and in report.md, never "it did not
// finish in time", and none of the findings it had handed over is listed or written.
func TestBoxAssessmentE2EWordsOutputCapStepSaysSo(t *testing.T) {
	raw := dashapi.BoxStepRaw{
		Step: "sast", Ran: true, EngineOutcome: "failed", EngineReason: "output_cap", Engine: "fake-scan", Version: "0",
		Findings: []dashapi.BoxFinding{{Step: "sast", RuleID: "python.eval-request-input", Level: "error", Path: "app.py", Line: 2, Message: "eval of a request value"}},
	}
	step, report, results := e2eWordsRun(t, raw)
	want := "unknown: the program printed more than 32 MiB, so none of its findings are listed here"
	if step.Status != "unknown" || step.Reason != "output_cap" || step.Findings != 0 || step.Words != want {
		t.Fatalf("sast = %+v, want unknown/output_cap with no findings and the words %q", step, want)
	}
	if strings.Contains(step.Words, "in time") {
		t.Errorf("the output bound reads as a time limit: %q", step.Words)
	}
	if !strings.Contains(report, "| "+want+". Plan a run on a smaller folder. |") {
		t.Errorf("the report's step row does not carry the words and the advice:\n%s", report)
	}
	if results != 0 {
		t.Errorf("findings.sarif holds %d results of a step that listed none", results)
	}
}

// e2eSampleFinding is the finding of the daemon's own sample for the sast step of the run, which a
// step that ran the sample reports first.
func e2eSampleFinding(t *testing.T, r *assessBoxRun) dashapi.BoxFinding {
	t.Helper()
	spec, ok := secassess.BoxCanaryFor(secassess.BoxSAST, r.in.Nonce)
	if !ok {
		t.Fatal("the sast step has no daemon sample")
	}
	return dashapi.BoxFinding{Step: "sast", RuleID: "python.eval-request-input", Level: "warning", Path: spec.File, Line: 6, Message: "sample"}
}

// TestBoxAssessmentE2EWordsCodeRulesStepSaysHowManyWereCopied: the code-rules step's status on the run
// view, in report.md and as data says how many files the program read and how many were copied, so a
// folder with files in a language the rules do not cover does not read as a scan of every file. The
// words are the status's only count: the files beside them are data, not a second sentence.
func TestBoxAssessmentE2EWordsCodeRulesStepSaysHowManyWereCopied(t *testing.T) {
	cases := []struct {
		name string
		raw  func(t *testing.T, r *assessBoxRun) dashapi.BoxStepRaw
		want string
	}{
		{
			name: "no findings, every file the program was given read",
			raw: func(t *testing.T, r *assessBoxRun) dashapi.BoxStepRaw {
				return dashapi.BoxStepRaw{
					Step: "sast", Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "fake-scan", Version: "0",
					Findings: []dashapi.BoxFinding{e2eSampleFinding(t, r)}, Files: 41, Copied: 120,
				}
			},
			want: "no findings reported; the program read 41 files, 120 were copied",
		},
		{
			name: "no findings, the program read a part of the files it was given",
			raw: func(t *testing.T, r *assessBoxRun) dashapi.BoxStepRaw {
				return dashapi.BoxStepRaw{
					Step: "sast", Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "fake-scan", Version: "0",
					Findings: []dashapi.BoxFinding{e2eSampleFinding(t, r)}, Files: 38, FilesGiven: 40, Copied: 120,
					Skipped: map[string]int{secassess.BoxSkipPartial: 2},
				}
			},
			want: "no findings reported in 38 of 40 files; 120 files were copied",
		},
		{
			name: "one file, one copied",
			raw: func(t *testing.T, r *assessBoxRun) dashapi.BoxStepRaw {
				return dashapi.BoxStepRaw{
					Step: "sast", Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "fake-scan", Version: "0",
					Findings: []dashapi.BoxFinding{e2eSampleFinding(t, r)}, Files: 1, Copied: 1,
				}
			},
			want: "no findings reported; the program read 1 file, 1 was copied",
		},
		{
			name: "a step that did not say how many were copied reads as it always did",
			raw: func(t *testing.T, r *assessBoxRun) dashapi.BoxStepRaw {
				return dashapi.BoxStepRaw{
					Step: "sast", Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "fake-scan", Version: "0",
					Findings: []dashapi.BoxFinding{e2eSampleFinding(t, r)}, Files: 41,
				}
			},
			want: "no findings reported",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			step, report, _ := e2eWordsRunOf(t, func(r *assessBoxRun) dashapi.BoxStepRaw { return tc.raw(t, r) })
			if step.Words != tc.want {
				t.Fatalf("words = %q, want %q (step %+v)", step.Words, tc.want, step)
			}
			if !strings.Contains(report, "| "+tc.want+" |") {
				t.Errorf("the report's step row does not carry the words %q:\n%s", tc.want, report)
			}
		})
	}
}

// TestBoxAssessmentE2EWordsCopiedCountReachesTheRunViewAsData: the copied count is a number on the
// run view's step beside the words, and a step that did not say has none.
func TestBoxAssessmentE2EWordsCopiedCountReachesTheRunViewAsData(t *testing.T) {
	step, _, _ := e2eWordsRunOf(t, func(r *assessBoxRun) dashapi.BoxStepRaw {
		return dashapi.BoxStepRaw{
			Step: "sast", Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "fake-scan", Version: "0",
			Findings: []dashapi.BoxFinding{e2eSampleFinding(t, r)}, Files: 41, Copied: 120,
		}
	})
	if step.Copied != 120 || step.Files != 41 {
		t.Fatalf("step = %+v, want 41 files read and 120 copied as data", step)
	}
}
