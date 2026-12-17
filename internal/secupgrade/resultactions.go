package secupgrade

import (
	"errors"
	"regexp"
	"strings"
)

// resultactions.go decides what a person can do with a finished trial
// (Try this upgrade result lane, 2026-12-15): create a branch from the
// commit that came back, apply it to the folder, open a pull request, and
// delete the trial's ref. The host reads the facts (the ref, the folder's
// HEAD and status, gh and the remotes) and runs the git commands; this file
// only decides, from rule tables walked top-down, and says why not.

// Ref states of a trial's returned ref.
const (
	RefPresent = "present"
	RefRemoved = "removed"
	RefMoved   = "moved"
	// RefNone: nothing came back from the trial.
	RefNone = "none"
)

// Why-not codes of the result's actions. The ones ResultFixReasons lists
// send the person outside the dialog, so each has a row in the dashboard's
// one fix table (web/src/lib/codeSecurityFixes.ts, family "result"); the
// others name a button of the dialog itself.
const (
	ResultNoGitIdentity    = "no_git_identity"
	ResultFolderHasChanges = "folder_has_changes"
	ResultNoRemote         = "no_remote"
	ResultNoGitHubRemote   = "no_github_remote"
	ResultNoGH             = "no_gh"

	ResultRefUnusable      = "ref_unusable"
	ResultAlreadyApplied   = "already_applied"
	ResultFolderHeadUnread = "folder_head_unreadable"
	ResultFolderMoved      = "folder_moved"
	ResultNoBranchYet      = "no_branch_yet"
)

// ResultFixReasons are the why-not codes whose fix is outside the dialog.
func ResultFixReasons() []string {
	return []string{ResultNoGitIdentity, ResultFolderHasChanges, ResultNoRemote, ResultNoGitHubRemote, ResultNoGH}
}

// MadeByLine is the line every commit Try this upgrade makes carries.
const MadeByLine = "Made by Observer's Try this upgrade."

// ResultFacts are what the host read for one finished trial.
type ResultFacts struct {
	// Ref is the trial's returned ref and RefState its state.
	Ref      string
	RefState string
	// TrialHead is the commit the trial started from; FolderHead the
	// folder's HEAD now ("" when it cannot be read).
	TrialHead  string
	FolderHead string
	// FolderClean says `git status` lists nothing (untracked files count).
	FolderClean bool
	// Applied says the folder's index already holds the trial's change.
	Applied bool
	// Branches are the branches made from this trial that still exist.
	Branches []string
	// GH says the GitHub command line is installed; GitHubRemote is the
	// name of a remote on github.com ("" when none); Remotes are all of
	// them, by name and host.
	GH           bool
	GitHubRemote string
	Remotes      []Remote
	// HasIdentity says git has a name and an email for this folder, which
	// a branch's commit is made with.
	HasIdentity bool
}

// ResultActions is what may be done now, each with why not.
type ResultActions struct {
	RefWords   string `json:"ref_words,omitempty"`
	CanBranch  bool   `json:"can_branch"`
	BranchWhy  string `json:"branch_why,omitempty"`
	BranchCode string `json:"branch_code,omitempty"`
	CanApply   bool   `json:"can_apply"`
	ApplyWhy   string `json:"apply_why,omitempty"`
	ApplyCode  string `json:"apply_code,omitempty"`
	CanPR      bool   `json:"can_pull_request"`
	PRWhy      string `json:"pull_request_why,omitempty"`
	PRCode     string `json:"pull_request_code,omitempty"`
	// PushRemote is the remote a branch is pushed to by hand when no
	// pull request can be opened from here ("" when there is none).
	PushRemote  string `json:"push_remote,omitempty"`
	CanForget   bool   `json:"can_forget"`
	ForgetWhy   string `json:"forget_why,omitempty"`
	AppliedNote string `json:"applied_note,omitempty"`
}

// refRows say what a ref state allows: the words and whether the commit
// can still be used.
var refRows = []struct {
	state  string
	usable bool
	words  func(f ResultFacts) string
}{
	{RefPresent, true, func(f ResultFacts) string { return "" }},
	{RefRemoved, false, func(f ResultFacts) string {
		return "The trial's ref " + f.Ref + " is no longer in the repository, so its change cannot be used. Run the trial again."
	}},
	{RefMoved, false, func(f ResultFacts) string {
		return "The trial's ref " + f.Ref + " now points at another commit, so it is not used. Run the trial again."
	}},
	{RefNone, false, func(f ResultFacts) string { return "Nothing came back from this trial." }},
}

// applyRows are why "Apply to my folder" is not offered, walked top-down;
// the first that applies says why.
var applyRows = []struct {
	applies func(f ResultFacts) bool
	code    string
	why     func(f ResultFacts) string
}{
	{func(f ResultFacts) bool { return f.Applied }, ResultAlreadyApplied, func(ResultFacts) string {
		return "The upgrade is already in your folder, as staged changes."
	}},
	{func(f ResultFacts) bool { return f.FolderHead == "" }, ResultFolderHeadUnread, func(ResultFacts) string {
		return "Your folder's commit could not be read. Create a branch instead."
	}},
	{func(f ResultFacts) bool { return f.FolderHead != f.TrialHead }, ResultFolderMoved, func(f ResultFacts) string {
		return "Your folder is no longer at commit " + short(f.TrialHead) + ", where the trial started. Create a branch instead."
	}},
	{func(f ResultFacts) bool { return !f.FolderClean }, ResultFolderHasChanges, func(ResultFacts) string {
		return "Your folder has changes of its own (or files git does not track). Commit or stash them first, or create a branch instead."
	}},
}

// prRows are why "Open a pull request" is not offered, walked top-down.
var prRows = []struct {
	applies func(f ResultFacts) bool
	code    string
	why     func(f ResultFacts) string
}{
	{func(f ResultFacts) bool { return f.GitHubRemote == "" && len(f.Remotes) == 0 }, ResultNoRemote, func(ResultFacts) string {
		return "This repository has no remote to push a branch to."
	}},
	{func(f ResultFacts) bool { return f.GitHubRemote == "" }, ResultNoGitHubRemote, func(f ResultFacts) string {
		return "This repository has no GitHub remote. Its remotes: " + remoteWords(f.Remotes) +
			". A pull request on another host is made there: push the branch, then open it on that host."
	}},
	{func(f ResultFacts) bool { return !f.GH }, ResultNoGH, func(ResultFacts) string {
		return "The GitHub command line (gh) is not installed on this machine."
	}},
	{func(f ResultFacts) bool { return len(f.Branches) == 0 }, ResultNoBranchYet, func(ResultFacts) string {
		return "Create a branch first: the pull request is opened from it."
	}},
}

// DecideResult is what may be done with a finished trial.
func DecideResult(f ResultFacts) ResultActions {
	var a ResultActions
	usable := false
	for _, r := range refRows {
		if r.state == f.RefState {
			usable, a.RefWords = r.usable, r.words(f)
			break
		}
	}
	if !usable {
		if a.RefWords == "" {
			a.RefWords = "The trial's ref could not be read."
		}
		a.BranchWhy, a.ApplyWhy = a.RefWords, a.RefWords
		a.BranchCode, a.ApplyCode = ResultRefUnusable, ResultRefUnusable
	} else {
		a.CanBranch, a.CanApply = true, true
		if !f.HasIdentity {
			a.CanBranch, a.BranchCode = false, ResultNoGitIdentity
			a.BranchWhy = "git has no name and email for this folder, so the branch's commit cannot be made in your name. Set them for this repository, then check again."
		}
		for _, r := range applyRows {
			if r.applies(f) {
				a.CanApply, a.ApplyCode, a.ApplyWhy = false, r.code, r.why(f)
				break
			}
		}
	}
	if f.Applied && usable {
		a.AppliedNote = "The upgrade is in your folder as staged changes. Commit them when you are ready."
	}
	a.CanPR = true
	for _, r := range prRows {
		if r.applies(f) {
			a.CanPR, a.PRCode, a.PRWhy = false, r.code, r.why(f)
			break
		}
	}
	if a.PRCode == ResultNoGitHubRemote {
		a.PushRemote = PushRemote(f.Remotes)
	}
	switch f.RefState {
	case RefPresent, RefMoved:
		a.CanForget = true
	default:
		a.ForgetWhy = "There is no ref of this trial to delete."
	}
	return a
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// branchUnsafe is every character a default branch name drops.
var branchUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// DefaultBranch is the branch name offered for a trial: "upgrade/ejs-3.1.10"
// ("upgrade/scope-pkg-1.2.3" for "@scope/pkg").
func DefaultBranch(pkg, to string) string {
	name := strings.Trim(branchUnsafe.ReplaceAllString(strings.TrimPrefix(pkg, "@"), "-"), "-.")
	ver := strings.Trim(branchUnsafe.ReplaceAllString(to, "-"), "-.")
	if name == "" {
		name = "package"
	}
	out := "upgrade/" + name
	if ver != "" {
		out += "-" + ver
	}
	if len(out) > MaxBranchName {
		out = strings.TrimRight(out[:MaxBranchName], "-.")
	}
	return out
}

// MaxBranchName caps a branch name a person types.
const MaxBranchName = 100

// branchPart is one "/"-separated part of a branch name this feature makes.
var branchPart = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

// CheckBranchName refuses a branch name git would refuse or that could be
// read as an option or a revision: plain parts of letters, digits, '.',
// '_' and '-', separated by '/', no part starting with '.' or '-', no
// "..", no ".lock" ending, at most MaxBranchName bytes. The host still has
// git check it.
func CheckBranchName(name string) error {
	switch {
	case name == "":
		return errors.New("a branch name is required")
	case len(name) > MaxBranchName:
		return errors.New("the branch name is too long")
	case strings.Contains(name, ".."), strings.HasSuffix(name, ".lock"), strings.HasSuffix(name, "."), name == "HEAD":
		return errors.New("git does not allow that branch name")
	}
	for _, p := range strings.Split(name, "/") {
		if !branchPart.MatchString(p) {
			return errors.New("use letters, digits, '.', '_', '-' and '/' only, and start each part with a letter or a digit")
		}
	}
	return nil
}

// BranchMessage is the commit message of a branch a person creates: the
// trial's own message, with the made-by line.
func BranchMessage(planMessage, pkg, from, to string) string {
	msg := strings.TrimSpace(planMessage)
	if msg == "" {
		msg = "Upgrade " + pkg + " from " + from + " to " + to
	}
	if !strings.Contains(msg, MadeByLine) {
		msg += "\n\n" + MadeByLine
	}
	return msg + "\n"
}

// FixableFailure says a finished trial's failure is handed to "Fix with an
// agent": the upgrade broke a step, or the version change itself failed.
func FixableFailure(v Verdict) bool {
	return v.Code == ResultBroke || (v.Code == ResultCouldNotRun && v.FailedPhase == PhaseApply && v.FailedKind == KindApply)
}
