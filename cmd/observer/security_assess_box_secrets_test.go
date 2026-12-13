//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

const boxSecretsTestNonce = "0123456789abcdef"

// boxSecretsRun makes a secrets step over a real folder: files is name -> content, and
// given lists the names the upload plan lists (a name with no file is a file that is
// gone), credShaped the names the plan kept out of the upload as credential-shaped.
func boxSecretsRun(t *testing.T, files map[string][]byte, given, credShaped []string, links map[string]string) *assessBoxRun {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(root, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range links {
		if err := os.Symlink(filepath.Join(root, target), filepath.Join(root, name)); err != nil {
			t.Skipf("symlinks are not available here: %v", err)
		}
	}
	m := sandboxremote.Manifest{}
	for _, n := range given {
		m.Files = append(m.Files, sandboxremote.ManifestFile{Path: n})
	}
	for _, n := range credShaped {
		m.Excluded = append(m.Excluded, sandboxremote.Exclusion{Path: n, Reason: sandboxremote.ExcludeCredentialShape})
	}
	// A file kept home for another reason is not the secrets step's to read.
	m.Excluded = append(m.Excluded, sandboxremote.Exclusion{Path: "linked-elsewhere", Reason: sandboxremote.ExcludeSymlink})
	r := &assessBoxRun{root: root, m: m}
	r.in.Nonce = boxSecretsTestNonce
	return r
}

// boxSecretsAssembled is what the daemon keeps of the secrets step's raw answer.
func boxSecretsAssembled(raw dashapi.BoxStepRaw) secassess.BoxStepResult {
	in := secassess.BoxStepRaw{
		Step: secassess.BoxStep(raw.Step), Ran: raw.Ran, NotRunReason: raw.NotRunReason, EngineOutcome: raw.EngineOutcome,
		EngineReason: raw.EngineReason, EngineCanary: raw.EngineCanary, Engine: raw.Engine, Files: raw.Files,
		FilesGiven: raw.FilesGiven, Skipped: raw.Skipped, Notes: raw.Notes,
	}
	for _, f := range raw.Findings {
		in.Findings = append(in.Findings, secassess.BoxFinding{Step: secassess.BoxStep(f.Step), Engine: f.Engine, RuleID: f.RuleID, Level: f.Level, Message: f.Message, Path: f.Path, Line: f.Line})
	}
	return secassess.BoxAssemble(secassess.BoxAssembleIn{Raw: []secassess.BoxStepRaw{in}, Nonce: boxSecretsTestNonce})[0]
}

// TestBoxSecretsStepCountsTheFilesItDidNotRead: when the secrets step skips a file as too
// large or binary, the step's status carries the count: "no findings reported in 3 of 5
// files", with the counts as data (Files, FilesGiven, Skipped by closed reason), not only in
// the notes. The credential-shaped file the plan kept out of the upload is read here and
// counts as given; a file kept home for another reason is not given to the step at all.
func TestBoxSecretsStepCountsTheFilesItDidNotRead(t *testing.T) {
	big := bytes.Repeat([]byte("a"), boxSecretsMaxFile+1)
	r := boxSecretsRun(t, map[string][]byte{
		"a.txt":   []byte("hello\n"),
		"b.go":    []byte("package b\n"),
		"c.bin":   append([]byte("MZ"), make([]byte, 64)...),
		"big.txt": big,
		".env":    []byte("DEBUG=1\n"),
	}, []string{"a.txt", "b.go", "c.bin", "big.txt"}, []string{".env"}, nil)

	raw := r.runSecrets(context.Background())
	if raw.Files != 3 || raw.FilesGiven != 5 {
		t.Fatalf("read %d of %d files, want 3 of 5", raw.Files, raw.FilesGiven)
	}
	want := map[string]int{secassess.BoxSkipTooLarge: 1, secassess.BoxSkipBinary: 1}
	if !reflect.DeepEqual(raw.Skipped, want) {
		t.Fatalf("skipped = %v, want %v", raw.Skipped, want)
	}
	res := boxSecretsAssembled(raw)
	if res.Status != secassess.BoxStatusNoneReported {
		t.Fatalf("status = %q (%q), want none_reported", res.Status, res.Reason)
	}
	if got := secassess.BoxStatusWords(res); got != "no findings reported in 3 of 5 files" {
		t.Fatalf("words = %q, want %q", got, "no findings reported in 3 of 5 files")
	}
	if !reflect.DeepEqual(res.Skipped, want) || res.Files != 3 || res.FilesGiven != 5 {
		t.Fatalf("result = files %d of %d, skipped %v; the counts did not reach the result", res.Files, res.FilesGiven, res.Skipped)
	}
	// Files the detectors did not read are a partial look, not a whole one: the step
	// still counts (none_reported, with the counts above), and its notes carry the
	// partial-coverage sentence beside the two that name the skipped files.
	if raw.EngineReason != secassess.BoxReasonPartial {
		t.Errorf("reason = %q, want %q", raw.EngineReason, secassess.BoxReasonPartial)
	}
	if !slices.Contains(res.Notes, secassess.BoxPartialNote) {
		t.Errorf("notes = %q, want the partial-coverage sentence", res.Notes)
	}
}

// TestBoxSecretsStepWithAFindingAndASkippedFileSaysTheLookWasPartial: a secret found in
// one file and another file too large to read is a finding (it is listed) with the same
// partial-coverage sentence, because a file with no finding listed may not have been read.
func TestBoxSecretsStepWithAFindingAndASkippedFileSaysTheLookWasPartial(t *testing.T) {
	big := bytes.Repeat([]byte("a"), boxSecretsMaxFile+1)
	r := boxSecretsRun(t, map[string][]byte{
		"leak.env": []byte(boxSecretsCanaryText("fedcba9876543210")),
		"big.txt":  big,
	}, []string{"leak.env", "big.txt"}, nil, nil)
	raw := r.runSecrets(context.Background())
	res := boxSecretsAssembled(raw)
	if res.Status != secassess.BoxStatusFound || len(res.Findings) != 1 {
		t.Fatalf("status = %q (%q) with %d findings, want found with one", res.Status, res.Reason, len(res.Findings))
	}
	if !slices.Contains(res.Notes, secassess.BoxPartialNote) {
		t.Errorf("notes = %q, want the partial-coverage sentence", res.Notes)
	}
}

// TestBoxSecretsStepWithAFileItCouldNotOpenIsUnknownAndSaysHowMuchWasRead: a file the step
// cannot open as a plain file (a link, or a file gone since the plan) keeps the status
// unknown, as before, and the count says how much was read.
func TestBoxSecretsStepWithAFileItCouldNotOpenIsUnknownAndSaysHowMuchWasRead(t *testing.T) {
	r := boxSecretsRun(t, map[string][]byte{"a.txt": []byte("hello\n"), "c.bin": {0, 1, 2}},
		[]string{"a.txt", "c.bin", "gone.txt", "link.txt"}, nil, map[string]string{"link.txt": "a.txt"})
	raw := r.runSecrets(context.Background())
	if raw.Files != 1 || raw.FilesGiven != 4 {
		t.Fatalf("read %d of %d files, want 1 of 4", raw.Files, raw.FilesGiven)
	}
	want := map[string]int{secassess.BoxSkipBinary: 1, secassess.BoxSkipUnreadable: 2}
	if !reflect.DeepEqual(raw.Skipped, want) {
		t.Fatalf("skipped = %v, want %v", raw.Skipped, want)
	}
	res := boxSecretsAssembled(raw)
	if res.Status != secassess.BoxStatusUnknown || res.Reason != "scan_incomplete" {
		t.Fatalf("status = %q (%q), want unknown scan_incomplete", res.Status, res.Reason)
	}
	if got := secassess.BoxStatusWords(res); got != "unknown: part of the files could not be read in full, so the result is not counted (1 of 4 files read)" {
		t.Fatalf("words = %q", got)
	}
}

// TestBoxSecretsStepThatReadEveryFileKeepsTheOlderWords: no skipped count, and the status
// reads as it always did.
func TestBoxSecretsStepThatReadEveryFileKeepsTheOlderWords(t *testing.T) {
	r := boxSecretsRun(t, map[string][]byte{"a.txt": []byte("hello\n"), "b.go": []byte("package b\n")}, []string{"a.txt", "b.go"}, nil, nil)
	raw := r.runSecrets(context.Background())
	if raw.Files != 2 || raw.FilesGiven != 2 || raw.Skipped != nil {
		t.Fatalf("read %d of %d, skipped %v; want 2 of 2 and none skipped", raw.Files, raw.FilesGiven, raw.Skipped)
	}
	res := boxSecretsAssembled(raw)
	if got := secassess.BoxStatusWords(res); got != "no findings reported" {
		t.Fatalf("words = %q, want the plain status", got)
	}
	if raw.EngineReason != "" || slices.Contains(res.Notes, secassess.BoxPartialNote) {
		t.Errorf("a step that read every file says its look was partial: reason %q, notes %q", raw.EngineReason, res.Notes)
	}
}

// TestBoxCLIPrintsTheFilesAStepRead: `observer security assess box` prints the same status words
// as the run view, with the files read of the files given when a step read fewer.
func TestBoxCLIPrintsTheFilesAStepRead(t *testing.T) {
	var out bytes.Buffer
	rows := []boxResultRow{
		{Step: "secrets", Status: "none_reported", Files: 9, FilesGiven: 12},
		{Step: "sast", Status: "found", Findings: 3, Files: 40, FilesGiven: 40, Engine: "Opengrep", Version: "1.2.3"},
	}
	if err := printBoxResult(&out, "run1", rows, "", boxFileCounts{Copied: 12}, 3, true, false, false, nil); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"no findings reported in 9 of 12 files", "3 reported [Opengrep 1.2.3]"} {
		if !bytes.Contains([]byte(got), []byte(want)) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	if bytes.Contains([]byte(got), []byte("3 reported in")) {
		t.Errorf("a step that read every file carries a count:\n%s", got)
	}
}

// TestBoxCLIPrintsTheFilesCopiedBesideTheCodeRulesStatus: the command's step line says how many of the
// project's files were copied beside what the program read, the same words as the run view, and a
// step that did not say how many were copied reads as before.
func TestBoxCLIPrintsTheFilesCopiedBesideTheCodeRulesStatus(t *testing.T) {
	var out bytes.Buffer
	rows := []boxResultRow{
		{Step: "secrets", Status: "none_reported", Files: 9, FilesGiven: 12},
		{Step: "sast", Status: "none_reported", Files: 41, Copied: 120, Engine: "Opengrep", Version: "1.2.3"},
		{Step: "sast", Status: "found", Findings: 3, Files: 38, FilesGiven: 40, Copied: 120},
		{Step: "sast", Status: "unknown", Reason: "output_cap", Copied: 120},
	}
	if err := printBoxResult(&out, "run1", rows, "", boxFileCounts{Copied: 12}, 3, true, false, false, nil); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"no findings reported in 9 of 12 files\n",
		"no findings reported; the program read 41 files, 120 were copied [Opengrep 1.2.3]",
		"3 reported in 38 of 40 files; 120 files were copied",
		"the program printed more than 32 MiB, so none of its findings are listed here; 120 files were copied. Plan a run on a smaller folder.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
}
