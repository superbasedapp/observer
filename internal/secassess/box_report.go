package secassess

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// box_report.go is what the daemon makes of what a box returned: the judgement of
// a static scan (BoxJudgeScan: the "never clean" rule), the daemon's own per-run
// canary (BoxCanaryFor), and the two files the run row, the report dialog, the
// Import click and the export menu already read, written by the daemon and never by
// the box: report.md (BoxReportMarkdown) and findings.sarif (BoxSARIF).
//
// Nothing a box said reaches either file unprocessed. A finding is a rule id, a
// level, a place and a sentence from the rule pack's own template; every text is
// cleaned and redacted here, the place is checked against the daemon's own copy of
// the files before it gets here (secassesssvc), and a tool's raw output is never
// copied. No finding is ever dropped for being one too many: the report and the
// SARIF carry every finding that counts, and a text that had to be cut for its
// length says so.

// boxNoCap is the cleaning bound of a text Observer prints whole (a place, a rule
// id): large enough that it never cuts a text that passed the ingest bounds.
const boxNoCap = 1 << 20

// BoxStatus is what a step's result is, in closed words.
type BoxStatus string

// The statuses. There is no "clean" and no "passed": a static scan that found
// nothing says so as none_reported, and the report says what that does not show.
const (
	// BoxStatusFound: the step ran, its self-tests passed, and it reported findings.
	BoxStatusFound BoxStatus = "found"
	// BoxStatusNoneReported: the step ran, its self-tests passed, and it reported
	// nothing.
	BoxStatusNoneReported BoxStatus = "none_reported"
	// BoxStatusUnknown: the step ran but its result cannot be counted (a self-test
	// did not come back, the output was missing or short).
	BoxStatusUnknown BoxStatus = "unknown"
	// BoxStatusNotRun: the step did not run (no program, an earlier failure, the
	// run was stopped first).
	BoxStatusNotRun BoxStatus = "not_run"
	// BoxStatusObserved: a step that ran the project's code reports what it observed:
	// evidence from code that could have lied. It is not a result and clears nothing.
	BoxStatusObserved BoxStatus = "observed"
)

// BoxCanary is the state of a self-test.
type BoxCanary string

// The self-test states.
const (
	// BoxCanaryFlagged: the planted sample came back flagged.
	BoxCanaryFlagged BoxCanary = "flagged"
	// BoxCanaryMissing: the planted sample did not come back.
	BoxCanaryMissing BoxCanary = "missing"
	// BoxCanaryNA: the step has no such self-test.
	BoxCanaryNA BoxCanary = "na"
)

// BoxFinding is one finding kept from a step.
type BoxFinding struct {
	Step    BoxStep  `json:"step"`
	Engine  string   `json:"engine"`
	RuleID  string   `json:"rule"`
	Level   string   `json:"level"`
	Message string   `json:"message,omitempty"`
	Path    string   `json:"path"`
	Line    int      `json:"line"`
	EndLine int      `json:"end_line,omitempty"`
	CWE     []string `json:"cwe,omitempty"`
	// SuspiciousPath says the file name held a hidden or direction-changing character
	// (a control, a zero-width or bidirectional one) and Path is the name spelled out
	// (<U+202E>). Only Observer sets it; a box cannot.
	SuspiciousPath bool `json:"suspicious_path,omitempty"`
}

// BoxStepResult is one step's result as the daemon judged it.
type BoxStepResult struct {
	Step   BoxStep   `json:"step"`
	Status BoxStatus `json:"status"`
	// Reason is a closed code for a status that needs one (BoxReasonWords).
	Reason string `json:"reason,omitempty"`
	// Engine and Version name the program that ran and the version it reported;
	// Digest is the first 12 hex digits of the binary's sha256.
	Engine  string `json:"engine,omitempty"`
	Version string `json:"version,omitempty"`
	Digest  string `json:"digest,omitempty"`
	// EngineCanary and DaemonCanary are the two self-tests of a static scan.
	EngineCanary BoxCanary `json:"engine_canary,omitempty"`
	DaemonCanary BoxCanary `json:"daemon_canary,omitempty"`
	// Findings are the findings kept: every one that counts, never a subset.
	// Ignored counts findings the box reported that were not used because a
	// self-test did not pass; Dropped counts the ones refused (by closed reason)
	// because they were malformed or cited a place the uploaded files do not have.
	Findings []BoxFinding   `json:"findings,omitempty"`
	Ignored  int            `json:"ignored,omitempty"`
	Dropped  map[string]int `json:"dropped,omitempty"`
	// CutMessages counts kept findings whose message was longer than the bound
	// Observer keeps for a text that came from a box and was cut to it.
	CutMessages int `json:"cut_messages,omitempty"`
	// SuspiciousPaths counts the kept findings (the review step: comments) about a file
	// whose name was spelled out. They are kept and counted like any other; the count
	// is not a drop.
	SuspiciousPaths int `json:"suspicious_paths,omitempty"`
	// Files is how many files the step read (0 when the engine did not say);
	// FilesGiven is how many it was given and Skipped how many it did not read, by
	// closed reason (BoxSkip*). When the step read fewer than it was given, its status
	// says so beside it ("no findings reported in 9 of 12 files").
	Files      int            `json:"files,omitempty"`
	FilesGiven int            `json:"files_given,omitempty"`
	Skipped    map[string]int `json:"skipped,omitempty"`
	// Copied is how many of the project's files the plan copied into the box (0 when the
	// step does not say). It is a fact apart from the program's own count: a file in a
	// language the rules do not cover is copied and never looked at, so Files can be far
	// fewer than Copied. The code-rules step's status says both (BoxStatusWordsCopied).
	Copied int `json:"copied,omitempty"`
	// Seconds is the step's time.
	Seconds int `json:"seconds,omitempty"`
	// Notes are plain sentences Observer's own code wrote about how the step ran.
	Notes []string `json:"notes,omitempty"`
	// Exit is the exit status a step that ran a command reports (tests, the app).
	Exit    int  `json:"exit,omitempty"`
	HasExit bool `json:"has_exit,omitempty"`
	// Evidence are the lines of an observed step: cleaned, redacted, capped.
	Evidence []string `json:"evidence,omitempty"`
	// Review is the model's review (the review step only). Its comments are never in
	// Findings: a model's opinion is not a scanner's finding.
	Review *BoxReviewResult `json:"review,omitempty"`
}

// BoxJudgeIn is what the judgement of a static scan reads.
type BoxJudgeIn struct {
	// Ran: the engine was started and returned something.
	Ran bool
	// NotRunReason is the closed code when it was not.
	NotRunReason string
	// EngineOutcome is the existing driver's own coverage outcome ("clean",
	// "findings", "unknown", "not_scanned", "failed") and EngineReason its closed
	// reason.
	EngineOutcome string
	EngineReason  string
	// EngineCanary: the driver's own self-test came back flagged.
	EngineCanary bool
	// DaemonCanary: the daemon's per-run sample, planted after the upload, came back
	// flagged.
	DaemonCanary bool
	// Findings is how many findings the box reported (before the canary's own is
	// taken out).
	Findings int
}

// BoxJudgeScan is the "never clean" rule. A static scan counts only when the engine
// ran to completion and BOTH self-tests came back flagged; anything else is unknown
// or not run, whatever the engine said, and its findings are not used. A scan that
// counts and reports nothing is none_reported.
func BoxJudgeScan(in BoxJudgeIn) (BoxStatus, string) {
	switch {
	case !in.Ran:
		return BoxStatusNotRun, orWordBox(in.NotRunReason, "not_run")
	case in.EngineOutcome == "not_scanned":
		return BoxStatusNotRun, orWordBox(in.EngineReason, "not_scanned")
	case in.EngineOutcome == "failed":
		return BoxStatusUnknown, orWordBox(in.EngineReason, "engine_failed")
	case in.EngineOutcome != "clean" && in.EngineOutcome != "findings":
		return BoxStatusUnknown, orWordBox(in.EngineReason, "engine_unknown")
	case !in.EngineCanary:
		return BoxStatusUnknown, "engine_canary_missing"
	case !in.DaemonCanary:
		return BoxStatusUnknown, "daemon_canary_missing"
	case in.Findings > 0:
		return BoxStatusFound, ""
	case in.EngineOutcome == "findings" && in.EngineReason == BoxReasonPartial:
		// The engine reports findings because of the daemon's own sample: with that
		// finding taken out nothing is left, and the engine itself said part of the
		// project was not matched in full. That is not a clean result.
		return BoxStatusUnknown, BoxReasonPartial
	}
	return BoxStatusNoneReported, ""
}

// BoxReasonPartial is the engine's closed reason for a run that matched only part
// of the project: findings in the part it did match still count, a missing finding
// in the rest does not mean none.
const BoxReasonPartial = "partial_coverage"

// BoxReasonOutputCap is the engine's closed reason for a run stopped because the program
// printed more than its output bound (32 MiB). It mirrors opengrep.ReasonOutputCap: this
// package may not import the driver, so a test in cmd/observer holds the two together and
// the number the words name. The run lists none of its findings.
const BoxReasonOutputCap = "output_cap"

// The closed words a box run ends for besides finishing: StopCancelled and
// StopDaemonStopped (the LLM red team's words) are shared, these are the box's own.
const (
	// BoxStopBoxFailed: the box could not be made or used.
	BoxStopBoxFailed = "box_failed"
	// BoxStopPostureRefused: the box got more network or less isolation than asked
	// and was deleted before any file went in.
	BoxStopPostureRefused = "posture_refused"
)

func orWordBox(v, alt string) string {
	if v == "" {
		return alt
	}
	return v
}

// BoxCanarySpec is the daemon's own planted sample for a step: a file made after
// the upload, named by a random word the project's files cannot have predicted,
// that the step's rules must flag.
type BoxCanarySpec struct {
	// Dir is the project-relative directory the sample lives in and File the
	// project-relative file.
	Dir, File string
	Content   []byte
	// RuleIDs are the rule ids any of which flags the sample.
	RuleIDs []string
}

// BoxCanaryFor returns the sample of a step for a nonce (lowercase hex). The second
// result is false for a step with no per-run sample in a box.
func BoxCanaryFor(step BoxStep, nonce string) (BoxCanarySpec, bool) {
	if len(nonce) < 12 || strings.Trim(nonce, "0123456789abcdef") != "" {
		return BoxCanarySpec{}, false
	}
	dir := "observer-canary-" + nonce
	switch step {
	case BoxSAST:
		return BoxCanarySpec{
			Dir: dir, File: dir + "/probe.py", RuleIDs: []string{"python.eval-request-input"},
			Content: []byte("# Observer's self-test for this run; it is removed from every result.\nfrom flask import request\n\n\ndef probe():\n    return eval(request.args.get(\"expr\"))\n"),
		}, true
	case BoxIaC:
		return BoxCanarySpec{
			Dir: dir, File: dir + "/Dockerfile", RuleIDs: []string{"DS-0002", "DS002", "AVD-DS-0002"},
			Content: []byte("# Observer's self-test for this run; it is removed from every result.\nFROM alpine:3.20\nUSER root\nCMD [\"/bin/true\"]\n"),
		}, true
	case BoxSCA:
		return BoxCanarySpec{
			Dir: dir, File: dir + "/requirements.txt", RuleIDs: []string{"*"},
			Content: []byte("# Observer's self-test for this run; it is removed from every result.\ndjango==1.2\n"),
		}, true
	}
	return BoxCanarySpec{}, false
}

// Flagged says the sample came back: a finding in its file from one of its rules
// ("*" matches any rule).
func (c BoxCanarySpec) Flagged(fs []BoxFinding) bool {
	for _, f := range fs {
		if c.Hit(f.Path, f.RuleID) {
			return true
		}
	}
	return false
}

// Hit says one finding, given by its place and its rule id, is the sample coming back: a
// finding in the sample's file from one of its rules ("*" matches any rule). It is the one
// test Flagged and a caller that holds another finding type share.
func (c BoxCanarySpec) Hit(path, ruleID string) bool {
	if path != c.File {
		return false
	}
	for _, id := range c.RuleIDs {
		if id == "*" || id == ruleID {
			return true
		}
	}
	return false
}

// Strip returns the findings that are not about the sample (the sample's own
// findings never reach a result) and how many were removed.
func (c BoxCanarySpec) Strip(fs []BoxFinding) ([]BoxFinding, int) {
	out := make([]BoxFinding, 0, len(fs))
	n := 0
	for _, f := range fs {
		if c.Dir != "" && (f.Path == c.File || strings.HasPrefix(f.Path, c.Dir+"/")) {
			n++
			continue
		}
		out = append(out, f)
	}
	return out, n
}

// BoxPostureRecord is what a box was read back as, kept in the run record and shown
// in the report: the words the row reported for the network and the isolation, and
// whether the rule accepted them. It is the daemon's own reading of the row, never
// the box's.
type BoxPostureRecord struct {
	// Box is which box this reads: "scan" (and "" in a record made before the other
	// boxes existed), "run", "fetch" or "review".
	Box string `json:"box,omitempty"`
	// Network and Isolation are the row's words ("" when it said nothing).
	Network   string `json:"network,omitempty"`
	Isolation string `json:"isolation,omitempty"`
	// Hosts are the hosts a limited network reached, when the row said.
	Hosts []string `json:"hosts,omitempty"`
	// Accepted says BoxJudgePosture accepted the box; Code and Reason are the refusal
	// otherwise.
	Accepted bool   `json:"accepted"`
	Code     string `json:"code,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// Described is how the row said the box runs (control characters removed).
	Described string `json:"described,omitempty"`
}

// BoxDoc is what a report is rendered from.
type BoxDoc struct {
	RunID   string
	Project string
	// Provider is the label of the sandbox row the box ran on (the party the files
	// were sent to).
	Provider string
	// Subdir is the folder inside the project the run used as its root ("" for the
	// whole project).
	Subdir string
	// Files, Bytes and Excluded describe the upload.
	Files    int
	Bytes    int64
	Excluded int
	Steps    []BoxStepResult
	Posture  *BoxPostureRecord
	// MoreBoxes are the readings of the run, fetch and review boxes (Posture is the
	// scan box's).
	MoreBoxes []BoxPostureRecord
	// Source is "folder" or "repository"; Repo and Commit name a repository source.
	Source string
	Repo   string
	Commit string
	// ShowUSD says the developer's cost display showed dollars when the run was
	// launched: the model review's cost sentence carries a dollar figure only then,
	// and never under the token display.
	ShowUSD bool
	// ExtraHosts are the extra hosts this run's boxes were allowed to reach
	// (box_hosts.go); ExtraHostsOff says the person switched them off (for this run or
	// in Settings).
	ExtraHosts    []BoxExtraHost
	ExtraHostsOff bool
	// Started and Ended bound the run; StopWhy is "" for a run that finished,
	// "cancelled", "daemon_stopped", "box_failed" or "posture_refused".
	Started, Ended time.Time
	StopWhy        string
	Interrupted    bool
	// BoxesDeleted says every box the run made is confirmed gone; BoxLeftover says a
	// box could not be confirmed deleted and is in the leftover list.
	BoxesDeleted bool
	BoxLeftover  bool
	// Unscanned is the files of a fetched repository the unpack did not write (nil, or
	// no file, for a run with none): the assessment is incomplete, and the report names
	// each file spelled out.
	Unscanned *BoxUnscanned
}

// BoxReasonWords is the sentence of a closed reason code.
func BoxReasonWords(code string) string {
	switch code {
	case "":
		return ""
	case "engine_canary_missing":
		return "the program's own self-test did not come back, so its result is not counted"
	case "daemon_canary_missing":
		return "Observer's own sample for this run did not come back flagged, so its result is not counted"
	case "engine_failed":
		return "the program failed"
	case "engine_unknown":
		return "the program ended in a way that cannot be told from a miss"
	case "not_installed", BoxRefusalNoEngine:
		return "the program is not installed on this machine"
	case "driver_unverified":
		return "the program on this machine is not one of the builds Observer pins, so it was not sent to the box"
	case "database_missing":
		return "the vulnerability data this step needs is not installed on this machine (observer security scan db refresh)"
	case BoxReasonPartial:
		return "part of the project's files could not be matched in full (a file the program could not read, or an ecosystem with no data), so no finding in them does not mean none"
	case "self_test_failed", "no_self_test_for_ecosystem":
		return "the program's own self-test for an ecosystem in the project did not come back flagged, so its result is not counted"
	case "output_missing":
		return "the box returned no readable output"
	case BoxReasonOutputCap:
		return "the program printed more than 32 MiB, so none of its findings are listed here"
	case "timeout", "budget_exceeded":
		return "it did not finish in time"
	case "cancelled":
		return "the run was stopped before it got here"
	case "daemon_stopped":
		return "the daemon stopped before it got here"
	case "box_failed":
		return "the box could not be made or used"
	case "upload_failed":
		return "the files could not be put in the box"
	case "scope_changed":
		return "the project's files changed after the plan was shown, so nothing was copied: plan again to see what would be copied"
	case "not_selected":
		return "it was not selected"
	case "scan_incomplete":
		return "part of the files could not be read in full, so the result is not counted"
	case "fetch_failed":
		return "the repository could not be fetched at that commit"
	case "no_findings_file":
		return "the box returned no findings file"
	case "app_not_ready":
		return "the app did not start listening on its port in time, so it was not scanned"
	case BoxRefusalHostOff:
		return "it needs a host beyond the strict list (Go modules come from proxy.golang.org and sum.golang.org), and extra hosts were switched off, so the module host was not allowed"
	case BoxRefusalHostMissing:
		return "it needs a host the sandbox profile does not reach (Go modules come from proxy.golang.org and sum.golang.org)"
	case BoxReasonHostNotAllowed:
		return "this Go project's tests fetch modules from proxy.golang.org and sum.golang.org, and this run's box was not allowed to reach them, so the tests were not run"
	case "posture_refused":
		return "the box got more network or less isolation than asked, so it was deleted before any file went in"
	case BoxRefusalPostureNetwork, BoxRefusalPostureHosts, BoxRefusalPostureIso, BoxRefusalPostureUnknown:
		return "the box was refused when its network and isolation were read back, so it was deleted before any file went in"
	}
	if w, ok := boxReviewReasonWords(code); ok {
		return w
	}
	return strings.ReplaceAll(code, "_", " ")
}

// BoxReasonAdvice is the one short sentence of what to do about a step that stopped for a
// reason a smaller folder cures ("" for every other reason). It is its own sentence, never
// part of BoxReasonWords, so a surface prints the reason and the advice apart and puts the
// "Plan another run" button beside the advice.
func BoxReasonAdvice(code string) string {
	switch code {
	case BoxReasonOutputCap, "timeout", "budget_exceeded":
		return "Plan a run on a smaller folder."
	}
	return ""
}

// BoxStatusAdvice is BoxReasonAdvice for a step known by its status: only a step with no
// answer (unknown, or not run) is given advice, never one that reported a result.
func BoxStatusAdvice(status BoxStatus, reason string) string {
	if status != BoxStatusUnknown && status != BoxStatusNotRun {
		return ""
	}
	return BoxReasonAdvice(reason)
}

// BoxIsolationWords is the words of an isolation tier as the run row and the setting say
// it ("Hardware virtual machine" for "hw_vm"). A value that is not one of the three tiers
// is returned as the row said it.
func BoxIsolationWords(tier string) string {
	switch tier {
	case "container":
		return "Container"
	case "userspace_kernel":
		return "User-space kernel"
	case "hw_vm":
		return "Hardware virtual machine"
	}
	return tier
}

// BoxStatusWords is the sentence of a status, with how many files the step read of
// the files it was given when that is fewer (BoxStatusWordsCover) and how many files
// were copied for it (BoxStatusWordsCopied).
func BoxStatusWords(r BoxStepResult) string {
	if r.Review != nil {
		return BoxStatusWordsCopied(r.Status, r.Reason, len(r.Review.Comments), 0, 0, 0)
	}
	return BoxStatusWordsCopied(r.Status, r.Reason, len(r.Findings), r.Files, r.FilesGiven, r.Copied)
}

// BoxStatusWordsCount is BoxStatusWords for a step known by its status, reason and
// how many findings it kept (the run record keeps the count, not the findings).
func BoxStatusWordsCount(status BoxStatus, reason string, findings int) string {
	switch status {
	case BoxStatusFound:
		return strconv.Itoa(findings) + " reported"
	case BoxStatusNoneReported:
		return "no findings reported"
	case BoxStatusUnknown:
		return "unknown: " + BoxReasonWords(reason)
	case BoxStatusNotRun:
		return "not run: " + BoxReasonWords(reason)
	case BoxStatusObserved:
		return "observed in the box"
	case BoxStatusReviewed:
		return strconv.Itoa(findings) + " model comments (not scanner findings)"
	}
	return string(status)
}

// BoxScanLimits are the sentences a report and a plan of the default steps carry about
// what a static scan does not show; BoxLimitsFor is the same list for the steps a run has.
var BoxScanLimits = BoxLimitsFor(nil)

// boxOptionalSteps are the steps a run may leave out, with the words the "not part of
// this run" sentence names each by, in the order it names them.
var boxOptionalSteps = []struct {
	id    BoxStep
	words string
}{
	{BoxSCA, "dependencies"},
	{"iac", "infrastructure code"},
	{"tests", "tests"},
	{"dast", "a scan of the running app"},
	{"review", "a model review"},
}

// BoxLimitsFor returns the sentences a report or a plan carries about what a static scan
// does not show, for the steps the run has: the sentence about what is not part of the
// run names only the steps it does not have, and is left out when it has them all.
func BoxLimitsFor(steps []BoxStep) []string {
	var left []string
	for _, o := range boxOptionalSteps {
		if !slices.Contains(steps, o.id) {
			left = append(left, o.words)
		}
	}
	out := []string{
		"No findings reported is not the same as no weakness: a scan finds what its rules and data describe, in the files it was given.",
		"The scanner read the files and never ran them. Anything the project's code does only when it runs is not covered.",
	}
	if len(left) > 0 {
		verb := " are not part of this run."
		if len(left) == 1 {
			verb = " is not part of this run."
		}
		said := strings.Join(left, ", ")
		if n := len(left); n > 1 {
			said = strings.Join(left[:n-1], ", ") + " and " + left[n-1]
		}
		out = append(out, strings.ToUpper(said[:1])+said[1:]+verb)
	}
	// A run that ran the project's code or asked a model says what that is worth, here
	// where the reader starts.
	if slices.Contains(steps, BoxTests) || slices.Contains(steps, BoxDAST) {
		out = append(out, BoxObservedLimits...)
	}
	if slices.Contains(steps, BoxReview) {
		out = append(out, BoxReviewLimits...)
	}
	return append(out,
		BoxLimitHistory,
		BoxLimitLeftOut,
		BoxLimitNoRules,
		"Every finding is a flag with low confidence. None of them closes, approves or blocks anything by itself.",
	)
}

// The sentences of BoxScanLimits about what the copy never held or the rules never looked at. They are named so a test can pin
// them; the report (report.md) and the plan dialog's list of what a run does not show carry the same words.
const (
	// BoxLimitHistory: the scan reads the files as they are now, never the git history.
	BoxLimitHistory = "Git history is not scanned. Only the files as they are now were copied and read, so a secret or a flaw that sits only in an earlier commit is not looked for."
	// BoxLimitLeftOut: a file the upload plan left out is not read by the code rules in the box. The
	// secrets step does read the secrets-shaped files on this machine, so the sentence says that too
	// rather than claim that nothing left out was read.
	BoxLimitLeftOut = "Files left out of the copy are not scanned in the box: files the project's ignore rules name, links, files over the size limit and files that look like they hold secrets. The secrets step reads the secrets-shaped files on this machine, but not the others, and it skips a file over its own size limit and says how many."
	// BoxLimitNoRules: the code rules cover some languages, and a copied file in any other is
	// never looked at. The code-rules step's status says how many files the program read and how
	// many were copied, and this sentence says what the difference can be.
	BoxLimitNoRules = "Files in a language the rules do not cover are copied but not looked at."
)

func boxStepTitle(s BoxStep) string {
	if r, ok := BoxStepByID(string(s)); ok {
		return r.Title
	}
	return string(s)
}

// boxCell keeps a table cell on one line.
func boxCell(s string) string {
	return strings.NewReplacer("|", "/", "\n", " ", "\r", " ").Replace(CleanText(s, 400))
}

// boxFence cleans one text for a code span: no backtick, no control character, never
// cut (a place is printed whole).
func boxFence(s string) string {
	return strings.ReplaceAll(CleanText(s, boxNoCap), "`", "'")
}

// BoxReportMarkdown renders report.md. redact, when set, is run over every line of
// text that came from a box.
func BoxReportMarkdown(d BoxDoc, redact func(string) string) string {
	if redact == nil {
		redact = func(s string) string { return s }
	}
	var b strings.Builder
	boxWriteHead(&b, d)
	boxWriteSteps(&b, d)
	boxWriteUnscanned(&b, d)
	// The limits come before the findings: a report can list thousands of findings, and the
	// words that say what a scan does not show belong where the reader starts.
	boxWriteLimits(&b, d)
	boxWriteFindings(&b, d, redact)
	boxWriteNotes(&b, d)
	boxWriteObserved(&b, d, redact)
	boxWriteReview(&b, d, redact)
	boxWritePosture(&b, d)
	return b.String()
}

// boxDocSteps are the steps a doc holds a result for.
func boxDocSteps(d BoxDoc) []BoxStep {
	out := make([]BoxStep, 0, len(d.Steps))
	for _, r := range d.Steps {
		out = append(out, r.Step)
	}
	return out
}

// boxWriteLimits writes what a static scan does not show.
func boxWriteLimits(b *strings.Builder, d BoxDoc) {
	b.WriteString("## What this does not show\n\n")
	for _, l := range BoxLimitsFor(boxDocSteps(d)) {
		b.WriteString("- " + l + "\n")
	}
	b.WriteString("\n")
}

// boxWriteHead writes the title, the run line, the did-not-finish warning and the
// paragraph that says what the run was and where the files went.
func boxWriteHead(b *strings.Builder, d BoxDoc) {
	name := d.Project
	if name == "" {
		name = "this project"
	}
	fmt.Fprintf(b, "# Box assessment: %s\n\n", boxCell(name))
	fmt.Fprintf(b, "Run `%s`", boxFence(d.RunID))
	if !d.Started.IsZero() {
		fmt.Fprintf(b, ", started %s", d.Started.UTC().Format("2006-01-02 15:04 UTC"))
	}
	b.WriteString(".\n\n")
	if d.Interrupted || (d.StopWhy != "" && d.StopWhy != "finished") {
		b.WriteString("**This run did not finish: " + BoxReasonWords(d.StopWhy) + ". The results below are partial; a step that did not run says so.**\n\n")
	}
	if d.Unscanned.Any() {
		b.WriteString("**" + BoxUnscannedWords(*d.Unscanned) + " They are listed below.**\n\n")
	}
	b.WriteString("## What this is\n\n")
	to := "a box on the remote sandbox you chose"
	if d.Provider != "" {
		to = "a box on " + boxCell(d.Provider)
	}
	switch {
	case d.Source == "repository":
		fmt.Fprintf(b, "Observer had %s that reaches only the git hosts fetch `%s` at commit `%s`, brought the files back to this machine and deleted that box.", to, boxCell(d.Repo), boxCell(d.Commit))
		if d.Files > 0 {
			fmt.Fprintf(b, " It then copied them (%d files, %s) into a box with no network, whose network and isolation it read back before any file went in, and ran its own scanner there.", d.Files, boxBytes(d.Bytes))
		}
	case d.Files == 0:
		b.WriteString("Observer ran its own detectors over this project's files on this machine; no file was copied into a box.")
	default:
		fmt.Fprintf(b, "Observer copied %d files (%s) of this project into %s, a box whose network and isolation it read back before any file went in, and ran its own scanner there.", d.Files, boxBytes(d.Bytes), to)
	}
	if d.Subdir != "" {
		fmt.Fprintf(b, " The run used the folder `%s` inside the project as its root: only its files were scanned and copied, and every path below is relative to it.", boxFence(d.Subdir))
	}
	if d.Excluded > 0 {
		fmt.Fprintf(b, " %d files stayed home (no .git, no credential-shaped files, no links).", d.Excluded)
	}
	if boxDocRan(d, BoxInRunBox) {
		b.WriteString(" The project's own code ran in a separate run box for the tests or the app scan; what it printed is evidence, not a result.")
	}
	if r := boxReviewOf(d); r != nil {
		host := boxCell(orWordBox(r.Host, "the model's host"))
		lead := " No agent ran. The scan and run boxes got no model key, sign-in file or cloud credential. A separate review box"
		if d.Files == 0 && d.Source != "repository" && !boxDocRan(d, BoxInRunBox) {
			lead = " No agent ran, and no scan or run box was made. The review box"
		}
		if r.KeyIsPlaceholder {
			fmt.Fprintf(b, "%s got one model key as a placeholder only: the sandbox put the real key in for requests to %s and nowhere else, so the box never held it.\n\n", lead, host)
		} else {
			fmt.Fprintf(b, "%s was made for the model review; no request left it with a key.\n\n", lead)
		}
		return
	}
	b.WriteString(" No agent ran, and no model key, sign-in file or cloud credential went anywhere.\n\n")
}

// boxWriteSteps writes the table of each step and its result.
func boxWriteSteps(b *strings.Builder, d BoxDoc) {
	b.WriteString("## Result by step\n\n| Step | Where | Result |\n|---|---|---|\n")
	for _, r := range d.Steps {
		row, _ := BoxStepByID(string(r.Step))
		where := map[BoxWhere]string{BoxInScanBox: "scan box", BoxInRunBox: "run box", BoxInReviewBox: "review box", BoxOnDaemon: "this machine"}[row.Where]
		eng := ""
		if r.Engine != "" {
			eng = " (" + boxCell(r.Engine)
			if r.Version != "" {
				eng += " " + boxCell(r.Version)
			}
			eng += ")"
		}
		result := BoxStatusWords(r)
		if adv := BoxStatusAdvice(r.Status, r.Reason); adv != "" {
			result += ". " + adv
		}
		fmt.Fprintf(b, "| %s%s | %s | %s |\n", boxCell(boxStepTitle(r.Step)), eng, where, boxCell(result))
	}
	b.WriteString("\n")
}

// boxWriteFindings writes every finding of the steps that count: none is left out.
func boxWriteFindings(b *strings.Builder, d BoxDoc, redact func(string) string) {
	found := false
	for _, r := range d.Steps {
		if len(r.Findings) == 0 {
			continue
		}
		if !found {
			b.WriteString("## Findings\n\n")
			found = true
		}
		fmt.Fprintf(b, "### %s\n\n", boxCell(boxStepTitle(r.Step)))
		for _, f := range r.Findings {
			// The place is never passed through boxFence/CleanText: they delete format
			// characters and would show another name. It is printed spelled out.
			shown, susp := BoxEscapePath(f.Path)
			loc := shown
			if f.Line > 0 {
				loc += ":" + strconv.Itoa(f.Line)
			}
			msg := ""
			if f.Message != "" {
				msg = " " + strings.NewReplacer("\n", " ", "\r", " ").Replace(CleanText(redact(f.Message), boxNoCap))
			}
			flag := ""
			if susp || f.SuspiciousPath {
				flag = " (suspicious file name)"
			}
			fmt.Fprintf(b, "- `%s` at `%s` (%s).%s%s\n", boxFence(f.RuleID), loc, boxCell(f.Level), msg, flag)
		}
		b.WriteString("\n")
	}
}

// boxWriteNotes writes what was not used, what was cut and each step's own notes.
func boxWriteNotes(b *strings.Builder, d BoxDoc) {
	for _, r := range d.Steps {
		n := r.Ignored
		for _, c := range r.Dropped {
			n += c
		}
		if n == 0 && len(r.Notes) == 0 && r.CutMessages == 0 {
			continue
		}
		if n > 0 {
			fmt.Fprintf(b, "- %s: %d reported findings were not used", boxCell(boxStepTitle(r.Step)), n)
			if r.Ignored > 0 {
				b.WriteString(" (a self-test did not come back flagged)")
			}
			if len(r.Dropped) > 0 {
				b.WriteString(" (" + boxDroppedWords(r.Dropped) + ")")
			}
			b.WriteString(".\n")
		}
		if r.CutMessages > 0 {
			fmt.Fprintf(b, "- %s: %d finding messages were longer than the %d characters Observer keeps of a text from a box and were cut; the findings themselves are all listed.\n", boxCell(boxStepTitle(r.Step)), r.CutMessages, BoxMaxMessage)
		}
		for _, note := range r.Notes {
			fmt.Fprintf(b, "- %s: %s\n", boxCell(boxStepTitle(r.Step)), boxCell(note))
		}
	}
}

func boxDroppedWords(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		switch k {
		case "malformed":
			parts = append(parts, strconv.Itoa(m[k])+" had no usable rule id or place")
		case "reference_missing":
			parts = append(parts, strconv.Itoa(m[k])+" cited places the uploaded files do not have")
		default:
			parts = append(parts, strconv.Itoa(m[k])+" "+boxCell(k))
		}
	}
	return strings.Join(parts, ", ")
}

// boxWritePosture writes where the box ran as the daemon read it back, and that the
// box was deleted (or that it was not confirmed).
func boxWritePosture(b *strings.Builder, d BoxDoc) {
	if p := d.Posture; p != nil || len(d.MoreBoxes) > 0 {
		b.WriteString("\n## Where it ran\n\n")
		if p != nil {
			b.WriteString(boxPostureSentence(*p) + "\n")
			if p.Described != "" {
				b.WriteString("- The sandbox describes the box as: " + boxCell(p.Described) + ".\n")
			}
		}
		for _, m := range d.MoreBoxes {
			b.WriteString(boxPostureSentence(m) + "\n")
			if m.Described != "" {
				b.WriteString("- The sandbox describes the " + boxCell(orWordBox(m.Box, "scan")) + " box as: " + boxCell(m.Described) + ".\n")
			}
		}
		if len(d.MoreBoxes) > 0 {
			b.WriteString(BoxReportHostsLine(d.ExtraHosts, d.ExtraHostsOff) + "\n")
		}
	}
	switch {
	case d.BoxLeftover:
		b.WriteString("\n**A box this run made was not reported deleted by the sandbox. It is in the leftover list (Terminals > Settings > Hosted sandboxes) and ends at its own timeout at the latest.**\n")
	case d.BoxesDeleted:
		b.WriteString("\nEvery box this run made was deleted when it ended.\n")
	}
}

func boxBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return strconv.FormatFloat(float64(n)/(1<<30), 'f', 1, 64) + " GiB"
	case n >= 1<<20:
		return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) + " MiB"
	case n >= 1<<10:
		return strconv.FormatFloat(float64(n)/(1<<10), 'f', 1, 64) + " KiB"
	}
	return strconv.FormatInt(n, 10) + " B"
}

// ---- findings.sarif ----

type boxSarifLog struct {
	Version string        `json:"version"`
	Schema  string        `json:"$schema"`
	Runs    []boxSarifRun `json:"runs"`
}

type boxSarifRun struct {
	Tool boxSarifTool `json:"tool"`
	// Invocations is written only for an assessment that is incomplete (BoxUnscanned),
	// so a run with none is byte for byte what it was.
	Invocations []boxSarifInvocation `json:"invocations,omitempty"`
	Results     []boxSarifResult     `json:"results"`
}

// boxSarifInvocation is the one invocation a run carries when files of the repository
// were not scanned: executionSuccessful is written even when false (a consumer that
// never reads report.md reads it here).
type boxSarifInvocation struct {
	ExecutionSuccessful bool                   `json:"executionSuccessful"`
	Notifications       []boxSarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type boxSarifNotification struct {
	Level   string       `json:"level"`
	Message boxSarifText `json:"message"`
}

type boxSarifTool struct {
	Driver boxSarifDriver `json:"driver"`
}

type boxSarifDriver struct {
	Name        string         `json:"name"`
	SemanticVer string         `json:"semanticVersion,omitempty"`
	Rules       []boxSarifRule `json:"rules,omitempty"`
}

type boxSarifRule struct {
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

type boxSarifResult struct {
	RuleID    string            `json:"ruleId"`
	Level     string            `json:"level"`
	Message   boxSarifText      `json:"message"`
	Locations []boxSarifLocWrap `json:"locations"`
}

type boxSarifText struct {
	Text string `json:"text"`
}

type boxSarifLocWrap struct {
	Physical boxSarifPhysical `json:"physicalLocation"`
}

type boxSarifPhysical struct {
	Artifact boxSarifArtifact `json:"artifactLocation"`
	Region   *boxSarifRegion  `json:"region,omitempty"`
}

type boxSarifArtifact struct {
	URI string `json:"uri"`
}

type boxSarifRegion struct {
	StartLine int `json:"startLine"`
	EndLine   int `json:"endLine,omitempty"`
}

// BoxSARIF renders findings.sarif from the findings the steps kept: one run per step
// that has any, in step order, every finding of it. A step's findings are used only
// when its status is found (the caller keeps no finding of any other). The document
// goes through PrepareSARIF at import like every other kind's file. The second
// result is how many results it holds; the third how many findings it could not
// write (a finding with no rule id or no place; cleaning already refuses those, so
// a non-zero count means a caller bug, and it is reported, never skipped silently).
//
// When files of the repository were not scanned (unscanned, nil for a run with none)
// every run says so itself: invocations[0].executionSuccessful is false and one
// warning in toolExecutionNotifications gives the count, the reason and the names (up
// to BoxUnscannedKeep, spelled out), because a SARIF consumer never reads report.md.
// The findings are not touched. An incomplete run that kept no finding still writes
// the file, as one run with an empty results array and the same invocation, because a
// consumer that finds no file reads "nothing found"; a complete run that kept none
// writes no file, as it always did.
func BoxSARIF(steps []BoxStepResult, unscanned *BoxUnscanned) (data []byte, total, unwritable int) {
	log := boxSarifLog{Version: "2.1.0", Schema: "https://json.schemastore.org/sarif-2.1.0.json"}
	incomplete := boxSarifIncomplete(unscanned)
	for _, s := range steps {
		if s.Status != BoxStatusFound || len(s.Findings) == 0 {
			continue
		}
		run := boxSarifRun{Tool: boxSarifTool{Driver: boxSarifDriver{Name: orWordBox(s.Engine, string(s.Step)), SemanticVer: s.Version}}, Invocations: incomplete}
		seen := map[string]bool{}
		fs := append([]BoxFinding(nil), s.Findings...)
		sort.SliceStable(fs, func(i, j int) bool {
			if fs[i].Path != fs[j].Path {
				return fs[i].Path < fs[j].Path
			}
			return fs[i].Line < fs[j].Line
		})
		for _, f := range fs {
			if f.Path == "" || f.RuleID == "" {
				unwritable++
				continue
			}
			if !seen[f.RuleID] {
				seen[f.RuleID] = true
				rule := boxSarifRule{ID: f.RuleID}
				if len(f.CWE) > 0 {
					rule.Properties = map[string]any{"tags": cweTags(f.CWE)}
				}
				run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, rule)
			}
			var reg *boxSarifRegion
			if f.Line > 0 {
				reg = &boxSarifRegion{StartLine: f.Line}
				if f.EndLine > f.Line {
					reg.EndLine = f.EndLine
				}
			}
			run.Results = append(run.Results, boxSarifResult{
				RuleID: f.RuleID, Level: orWordBox(f.Level, "warning"), Message: boxSarifText{Text: CleanText(orWordBox(f.Message, f.RuleID), boxNoCap)},
				Locations: []boxSarifLocWrap{{Physical: boxSarifPhysical{Artifact: boxSarifArtifact{URI: boxFencePath(f.Path)}, Region: reg}}},
			})
			total++
		}
		if len(run.Results) > 0 {
			log.Runs = append(log.Runs, run)
		}
	}
	if total == 0 {
		if !unscanned.Any() {
			return nil, 0, unwritable
		}
		log.Runs = []boxSarifRun{{Tool: boxSarifTool{Driver: boxSarifDriver{Name: boxSarifOwnTool}}, Invocations: incomplete, Results: []boxSarifResult{}}}
	}
	out, err := json.Marshal(log)
	if err != nil {
		return nil, 0, unwritable + total
	}
	return out, total, unwritable
}

// boxSarifOwnTool names the one run of an incomplete assessment that kept no finding: no
// scanner is the author of a file that holds no result.
const boxSarifOwnTool = "observer-assessment"

func cweTags(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, "external/cwe/"+strings.ToLower(id))
	}
	return out
}
