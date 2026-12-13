package secassess

import (
	"strings"
	"unicode/utf8"
)

// box_assemble.go is the trust path between what a box (or an engine run on this
// machine's behalf) returned and what Observer keeps. Everything arrives as
// BoxStepRaw: data. BoxAssemble judges it, in one place and with no I/O:
//
//   - the daemon's own per-run sample is looked for in the findings the box
//     returned, and every finding about the sample is removed before anything else
//     reads them;
//   - a place the daemon's own copy of the files does not have is refused (the
//     reference check: the caller supplies the lookup);
//   - the never-clean rule (BoxJudgeScan) turns the engine's own outcome and both
//     self-tests into a status; a step that does not count keeps none of its
//     findings;
//   - every text that came from the box is cleaned and redacted, and the findings
//     that count are all kept: there is no cap on how many.

// BoxMaxMessage is the most characters Observer keeps of one finding's message, a
// text that came from a box. A longer one is cut and the step's CutMessages counts
// it; the finding itself is kept.
const BoxMaxMessage = 2000

// BoxStepRaw is one step as the box or the engine reported it.
type BoxStepRaw struct {
	Step BoxStep
	// Ran: the step was started and returned something; NotRunReason is the closed
	// code when it was not.
	Ran          bool
	NotRunReason string
	// EngineOutcome and EngineReason are the existing driver's own coverage outcome
	// and reason ("" when the step has no engine); EngineCanary is its own self-test.
	EngineOutcome string
	EngineReason  string
	EngineCanary  bool
	// Findings are what the box reported, canary findings included.
	Findings []BoxFinding
	// Engine, Version and Digest name the program; Files and Seconds are its counts.
	// Files is how many of the files the step was given it read, FilesGiven how many
	// it was given (0 when the step does not say), and Skipped says by closed reason
	// (BoxSkip*) how many it did not read.
	Engine, Version, Digest string
	Files, Seconds          int
	FilesGiven              int
	Skipped                 map[string]int
	// Copied is how many of the project's files were copied into the box for the step (0 when
	// the step does not say); see BoxStepResult.Copied.
	Copied int
	Notes  []string
	// Exit, HasExit and Evidence are what a step that ran the project's code reports.
	Exit     int
	HasExit  bool
	Evidence []string
	// Review is what the review step returned (the model's reply and the cost); Ran,
	// NotRunReason and EngineReason say how the call went (EngineReason is a closed
	// reason for a call that was made and gave no usable answer).
	Review *BoxReviewRaw
}

// BoxAssembleIn is what the assembly reads.
type BoxAssembleIn struct {
	Raw []BoxStepRaw
	// Nonce names this run's samples (lowercase hex).
	Nonce string
	// Check is the reference check against the daemon's own copy of the files: it
	// reports whether the place exists. nil keeps every finding.
	Check func(f BoxFinding) bool
	// Redact is run over every text that came from the box; nil keeps it as is.
	Redact func(string) string
}

// BoxMaxEvidenceLines and BoxMaxEvidenceLine bound what an observed step keeps, and
// BoxMaxObservedFindings the findings an app scan keeps as evidence.
const (
	BoxMaxEvidenceLines    = 24
	BoxMaxEvidenceLine     = 200
	BoxMaxObservedFindings = 200
)

// BoxMaxNotes is the most notes a step keeps (notes are short sentences Observer's
// own code wrote, not findings).
const BoxMaxNotes = 16

// BoxAssemble judges the raw steps and returns the results.
func BoxAssemble(in BoxAssembleIn) []BoxStepResult {
	redact := in.Redact
	if redact == nil {
		redact = func(s string) string { return s }
	}
	out := make([]BoxStepResult, 0, len(in.Raw))
	for _, raw := range in.Raw {
		row, known := BoxStepByID(string(raw.Step))
		res := BoxStepResult{
			Step: raw.Step, Engine: CleanText(raw.Engine, 40), Version: CleanText(raw.Version, 40), Digest: boxHex(raw.Digest, 12),
			Files: clampInt(raw.Files, 0, 1<<30), Seconds: clampInt(raw.Seconds, 0, 1<<20),
			FilesGiven: clampInt(raw.FilesGiven, 0, 1<<30), Skipped: BoxCleanSkipped(raw.Skipped), Copied: clampInt(raw.Copied, 0, 1<<30),
		}
		for _, n := range raw.Notes {
			if n = CleanText(n, 200); n != "" && len(res.Notes) < BoxMaxNotes {
				res.Notes = append(res.Notes, n)
			}
		}
		if !known {
			res.Status, res.Reason = BoxStatusNotRun, "unknown_step"
			out = append(out, res)
			continue
		}
		switch row.Trust {
		case BoxTrustObserved:
			assembleObserved(&res, raw, redact)
		case BoxTrustModel:
			assembleReview(&res, raw, redact)
		default:
			assembleScan(&res, raw, in, redact)
		}
		out = append(out, res)
	}
	return out
}

// assembleObserved is the trust path of a step that ran the project's code (the
// tests, the app scan): what it printed is kept as evidence of what it printed,
// cleaned, redacted and capped, and what an app scan reported is kept beside it as
// evidence too, never counted as a scanner's finding: no self-test vouches for code
// that ran, so nothing here reads as a pass or as clean.
func assembleObserved(res *BoxStepResult, raw BoxStepRaw, redact func(string) string) {
	if !raw.Ran {
		res.Status, res.Reason = BoxStatusNotRun, orWordBox(raw.NotRunReason, "not_run")
		return
	}
	res.Status, res.Exit, res.HasExit = BoxStatusObserved, raw.Exit, raw.HasExit
	for _, l := range raw.Evidence {
		if len(res.Evidence) == BoxMaxEvidenceLines {
			break
		}
		if l = CleanText(redact(l), BoxMaxEvidenceLine); l != "" {
			res.Evidence = append(res.Evidence, l)
		}
	}
	for _, f := range raw.Findings {
		if len(res.Findings) == BoxMaxObservedFindings {
			break
		}
		k, _, ok := cleanBoxFinding(f, redact)
		if !ok {
			addDropped(res, "malformed")
			continue
		}
		boxShowFindingPath(res, &k)
		res.Findings = append(res.Findings, k)
	}
	if res.SuspiciousPaths > 0 && len(res.Notes) < BoxMaxNotes {
		res.Notes = append(res.Notes, boxSuspiciousNote(res.SuspiciousPaths, "finding"))
	}
	res.EngineCanary, res.DaemonCanary = BoxCanaryNA, BoxCanaryNA
}

func assembleScan(res *BoxStepResult, raw BoxStepRaw, in BoxAssembleIn, redact func(string) string) {
	spec, hasSpec := BoxCanaryFor(raw.Step, in.Nonce)
	found := raw.Findings
	daemon := true
	res.DaemonCanary = BoxCanaryNA
	if hasSpec {
		daemon = spec.Flagged(found)
		res.DaemonCanary = BoxCanaryMissing
		if daemon {
			res.DaemonCanary = BoxCanaryFlagged
		}
		found, _ = spec.Strip(found)
	}
	res.EngineCanary = BoxCanaryMissing
	if raw.EngineCanary {
		res.EngineCanary = BoxCanaryFlagged
	}
	status, reason := BoxJudgeScan(BoxJudgeIn{
		Ran: raw.Ran, NotRunReason: raw.NotRunReason, EngineOutcome: raw.EngineOutcome, EngineReason: raw.EngineReason,
		EngineCanary: raw.EngineCanary, DaemonCanary: daemon, Findings: len(found),
	})
	if !raw.Ran {
		res.EngineCanary, res.DaemonCanary = BoxCanaryNA, BoxCanaryNA
	}
	if status != BoxStatusFound && status != BoxStatusNoneReported {
		// A step that does not count keeps none of its findings.
		res.Status, res.Reason, res.Ignored = status, reason, len(found)
		return
	}
	kept := make([]BoxFinding, 0, len(found))
	for _, f := range found {
		k, cut, ok := cleanBoxFinding(f, redact)
		if !ok {
			addDropped(res, "malformed")
			continue
		}
		k.Step = raw.Step
		if in.Check != nil && !in.Check(k) {
			addDropped(res, "reference_missing")
			continue
		}
		if cut {
			res.CutMessages++
		}
		boxShowFindingPath(res, &k)
		kept = append(kept, k)
	}
	res.Findings = kept
	if res.SuspiciousPaths > 0 && len(res.Notes) < BoxMaxNotes {
		res.Notes = append(res.Notes, boxSuspiciousNote(res.SuspiciousPaths, "finding"))
	}
	res.Status = BoxStatusNoneReported
	if len(kept) > 0 {
		res.Status = BoxStatusFound
	}
	if len(kept) == 0 && len(res.Dropped) > 0 {
		// Everything the box reported was malformed or cited places the files do not
		// have: that is not a scan with nothing to say.
		res.Status, res.Reason = BoxStatusUnknown, "references_refused"
	}
	if raw.EngineReason == BoxReasonPartial && (raw.EngineOutcome == "findings" || raw.EngineOutcome == "clean") &&
		(res.Status == BoxStatusFound || res.Status == BoxStatusNoneReported) && len(res.Notes) < BoxMaxNotes {
		// The step counts, but it said part of the project was not matched in full (a
		// file too large or binary for the secret detectors, or part of a file the
		// engine could not match): a file with no finding listed may not have been
		// checked, whether or not any finding is listed.
		res.Notes = append(res.Notes, BoxPartialNote)
	}
}

// BoxPartialNote is the sentence a counted step carries when it said part of the
// project's files were not matched in full.
const BoxPartialNote = "Part of the project's files could not be matched in full, so a file with no finding listed here may not have been checked."

func addDropped(res *BoxStepResult, why string) {
	if res.Dropped == nil {
		res.Dropped = map[string]int{}
	}
	res.Dropped[why]++
}

// cleanBoxFinding cleans one finding's texts and bounds its numbers; a finding with
// no rule id or no structurally valid place is refused. The path stays RAW here (the
// reference check opens the file by it); the caller ends with boxShowFindingPath. The
// second result says the message was cut to BoxMaxMessage.
func cleanBoxFinding(f BoxFinding, redact func(string) string) (BoxFinding, bool, bool) {
	f.RuleID = CleanText(f.RuleID, 120)
	f.Path = cleanBoxPath(f.Path)
	f.SuspiciousPath = false // Observer's own flag: a box cannot set it
	if f.RuleID == "" || f.Path == "" {
		return f, false, false
	}
	f.Engine = CleanText(f.Engine, 40)
	msg := redact(f.Message)
	cut := utf8.RuneCountInString(msg) > BoxMaxMessage
	f.Message = CleanText(msg, BoxMaxMessage)
	switch f.Level {
	case "error", "warning", "note":
	default:
		f.Level = "warning"
	}
	f.Line = clampInt(f.Line, 0, 10_000_000)
	f.EndLine = clampInt(f.EndLine, 0, 10_000_000)
	if f.Line == 0 || f.EndLine < f.Line {
		f.EndLine = 0
	}
	var cwe []string
	for _, c := range f.CWE {
		if id := cweTagID(c); id != "" && len(cwe) < 4 {
			cwe = append(cwe, "CWE-"+id)
		}
	}
	f.CWE = cwe
	return f, cut, true
}

func boxHex(s string, n int) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) > n {
		s = s[:n]
	}
	if strings.Trim(s, "0123456789abcdef") != "" {
		return ""
	}
	return s
}

func clampInt(v, lo, hi int) int {
	switch {
	case v < lo:
		return lo
	case v > hi:
		return hi
	}
	return v
}
