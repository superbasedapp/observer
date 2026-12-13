//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secdetect"
)

// security_assess_box_secrets.go is the box assessment's secrets step: it runs on
// this machine, over the copy of the files the upload plan listed (and the files
// the plan kept out of the upload as credential-shaped, which never leave the
// machine), with Observer's own detectors. No engine goes into the box for it, and
// no box is needed for it. The detector is trusted by its own self-test: a known
// synthetic secret, made from this run's random word, must be flagged before any
// result counts.
//
// Ported from the fork's security_assess_box_secrets.go (805bc6f5ef). Changes: a
// file is read through boxReadRegular (a regular file reached by no link, the file
// opened being the file checked; the fork checked with Lstat and then opened by
// path), and the weaker hints the detector records but does not block on are
// counted in a note instead of being dropped without a word.

const (
	// boxSecretsMaxFile is the most bytes of one file the step reads.
	boxSecretsMaxFile = 4 << 20
	// boxSecretsFileDeadline bounds one file's scan.
	boxSecretsFileDeadline = 3 * time.Second
	// boxSecretsBudget bounds the whole step.
	boxSecretsBudget = 4 * time.Minute
)

// boxSecretsCanaryText is the synthetic secret the detector must flag: an AWS-shaped
// key made from the run's word.
func boxSecretsCanaryText(nonce string) string {
	if len(nonce) < 12 {
		return ""
	}
	return "# Observer's self-test for this run; it is never shown.\nAWS_SECRET=AKIA" + strings.ToUpper(nonce[:12]) + "WXYZ\n"
}

// runSecrets scans the files on this machine.
func (r *assessBoxRun) runSecrets(ctx context.Context) dashapi.BoxStepRaw {
	raw := dashapi.BoxStepRaw{Step: string(secassess.BoxSecrets), Engine: "Observer detectors", EngineOutcome: "clean"}
	if r.planCode != "" {
		return boxNotRun(string(secassess.BoxSecrets), r.planCode)
	}
	sc := secdetect.Scanner{}
	if text := boxSecretsCanaryText(r.in.Nonce); text != "" {
		res := sc.Scan(text, "canary.env", secdetect.PostWriteLimits(256))
		for _, h := range res.Hits {
			if h.Type == "aws_access_key" && h.Blocking() {
				raw.EngineCanary = true
			}
		}
	}
	raw.Ran = true
	start := time.Now()
	var paths []string
	for _, f := range r.m.Files {
		paths = append(paths, f.Path)
	}
	for _, e := range r.m.Excluded {
		if e.Reason == sandboxremote.ExcludeCredentialShape {
			paths = append(paths, e.Path)
		}
	}
	raw.FilesGiven = len(paths)
	var skippedLarge, skippedBinary, skippedUnread, incomplete, weak int
	for _, rel := range paths {
		if ctx.Err() != nil || time.Since(start) > boxSecretsBudget {
			raw.EngineOutcome, raw.EngineReason = "unknown", "budget_exceeded"
			break
		}
		data, err := boxReadRegular(r.root, rel, boxSecretsMaxFile)
		if err != nil {
			skippedUnread++
			continue
		}
		if len(data) > boxSecretsMaxFile {
			skippedLarge++
			continue
		}
		if bytes.IndexByte(data[:min(len(data), 4096)], 0) >= 0 {
			skippedBinary++
			continue
		}
		raw.Files++
		res := sc.Scan(string(data), rel, secdetect.Limits{MaxBytes: boxSecretsMaxFile, Deadline: boxSecretsFileDeadline})
		if res.Status == secdetect.StatusIncomplete {
			incomplete++
		}
		for _, h := range res.Hits {
			if !h.Blocking() {
				weak++
				continue
			}
			raw.Findings = append(raw.Findings, dashapi.BoxFinding{
				Step: string(secassess.BoxSecrets), Engine: "observer", RuleID: secdetect.SecretRulePrefix + h.Type, Level: "error",
				Message: "A " + h.Type + " secret is in this file.", Path: rel, Line: h.Line, CWE: []string{"CWE-798"},
			})
		}
	}
	if (incomplete > 0 || skippedUnread > 0) && raw.EngineOutcome == "clean" {
		raw.EngineOutcome, raw.EngineReason = "unknown", "scan_incomplete"
	}
	if raw.EngineOutcome == "clean" && len(raw.Findings) > 0 {
		raw.EngineOutcome = "findings"
	}
	if skippedLarge+skippedBinary > 0 && raw.EngineReason == "" && (raw.EngineOutcome == "clean" || raw.EngineOutcome == "findings") {
		// A file too large or binary for the detectors was not read, so a step that
		// reports nothing did not look at every file: the report says part of the
		// project was not matched in full (the count above says how many).
		raw.EngineReason = secassess.BoxReasonPartial
	}
	raw.Seconds = int(time.Since(start).Seconds())
	// The counts travel as data (Files read of FilesGiven, Skipped by closed reason)
	// to the run row, which words the step "no findings reported in N of M files";
	// the notes below are the same facts for report.md.
	raw.Skipped = boxSecretsSkipped(skippedLarge, skippedBinary, skippedUnread)
	raw.Notes = append(raw.Notes, boxSecretsNotes(skippedLarge, skippedBinary, skippedUnread, weak)...)
	return raw
}

// boxSecretsNotes are the sentences report.md carries for what the step did not read or
// list: the files skipped by closed reason, and the weaker hints it left out.
func boxSecretsNotes(large, binary, unreadable, weak int) []string {
	var notes []string
	if large > 0 {
		notes = append(notes, strconv.Itoa(large)+" files over 4 MiB were not read.")
	}
	if binary > 0 {
		notes = append(notes, strconv.Itoa(binary)+" binary files were not read.")
	}
	if unreadable > 0 {
		notes = append(notes, strconv.Itoa(unreadable)+" files could not be opened as plain files (a link, or a file that changed while it was read).")
	}
	if weak > 0 {
		notes = append(notes, strconv.Itoa(weak)+" weaker hints (high-entropy strings the detectors do not treat as a secret by themselves) were not listed.")
	}
	return notes
}

// boxSecretsSkipped is the step's skipped count by closed reason (secassess.BoxSkip*);
// nil when every file was read.
func boxSecretsSkipped(large, binary, unreadable int) map[string]int {
	return secassess.BoxCleanSkipped(map[string]int{
		secassess.BoxSkipTooLarge: large, secassess.BoxSkipBinary: binary, secassess.BoxSkipUnreadable: unreadable,
	})
}
