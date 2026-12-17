//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secupgrade"
	"github.com/marmutapp/superbased-observer/internal/workspace"
)

// security_upgrade_result.go is what a person does with a finished "Try
// this upgrade" trial (result lane, 2026-12-15; dashapi.UpgradeTrialResults):
// a branch made from the returned commit in the person's own git name, the
// change applied to a clean folder at the commit the trial started from, a
// pull request opened from that branch in a dashboard terminal, and the
// trial's ref deleted. secupgrade.DecideResult decides what is offered;
// this file reads the facts and runs git. Every git command here is the
// trial's hardened git (no hooks, no fsmonitor, no system or global config;
// trialGit), except the read of the person's own name and email, which is
// the one value global config holds. Nothing runs the project's code: no
// checkout hook, no install, no build. The dashboard routes take the
// confirm token, and guard rule R-165 refuses them to an agent.

// upgradeResultMu serializes the result actions of this daemon.
var upgradeResultMu sync.Mutex

// upgradeResultRefused is a refusal that changes nothing.
func upgradeResultRefused(why string) error {
	return fmt.Errorf("%w: %s", dashapi.ErrUpgradeResultRefused, why)
}

// finishedTrial reads a trial that has finished.
func (u *upgradeTrialRunner) finishedTrial(id string) (dashapi.UpgradeTrial, error) {
	rec, ok := u.Trial(id)
	if !ok {
		return rec, upgradeResultRefused("there is no such trial")
	}
	if rec.State != "done" {
		return rec, upgradeResultRefused("the trial is still running")
	}
	return rec, nil
}

// trialRefState reads the trial's returned ref: present at the commit the
// trial recorded, moved, removed, or none came back.
func trialRefState(ctx context.Context, rec dashapi.UpgradeTrial) string {
	if !strings.HasPrefix(rec.Branch, workspace.ReturnRefPrefix) || !workspace.ValidSHA(rec.Commit) {
		return secupgrade.RefNone
	}
	out, err := trialGit(ctx, rec.ProjectRoot, "rev-parse", "--verify", "--quiet", rec.Branch+"^{commit}")
	switch got := strings.TrimSpace(string(out)); {
	case err != nil || got == "":
		return secupgrade.RefRemoved
	case got != rec.Commit:
		return secupgrade.RefMoved
	}
	return secupgrade.RefPresent
}

// trialChange is the package and versions a trial changed.
func trialChange(rec dashapi.UpgradeTrial) (pkg, from, to string) {
	if rec.Choice != nil {
		return rec.Choice.Package, rec.Choice.From, rec.Choice.To
	}
	return rec.Finding.Name, rec.Finding.Version, rec.Finding.Suggested
}

// gitIdentity is the person's git name and email for repo, read with their
// global config (git config only reads; hooks and fsmonitor are off).
func gitIdentity(ctx context.Context, repo string) (name, email string) {
	get := func(key string) string {
		out, err := runReturnGit(ctx, workspace.Step{Argv: []string{
			"git", "-C", repo, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "config", "--get", key,
		}})
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	name, email = get("user.name"), get("user.email")
	if strings.ContainsAny(name+email, "\n\r\x00<>") {
		return "", ""
	}
	return name, email
}

// readRemotes are the repository's remotes, by name and host only
// (secupgrade.ParseRemotes; an address is never kept).
func readRemotes(ctx context.Context, repo string) []secupgrade.Remote {
	out, err := trialGit(ctx, repo, "remote", "-v")
	if err != nil {
		return nil
	}
	return secupgrade.ParseRemotes(string(out))
}

// branchExists says refs/heads/name exists in repo.
func branchExists(ctx context.Context, repo, name string) bool {
	out, err := trialGit(ctx, repo, "rev-parse", "--verify", "--quiet", "refs/heads/"+name)
	return err == nil && strings.TrimSpace(string(out)) != ""
}

// resultFacts reads everything DecideResult needs.
func (u *upgradeTrialRunner) resultFacts(ctx context.Context, rec dashapi.UpgradeTrial) secupgrade.ResultFacts {
	f := secupgrade.ResultFacts{Ref: rec.Branch, RefState: trialRefState(ctx, rec), TrialHead: rec.Head}
	if rec.RefDeleted && f.RefState != secupgrade.RefPresent {
		f.RefState = secupgrade.RefRemoved
	}
	repo := rec.ProjectRoot
	if out, err := trialGit(ctx, repo, "rev-parse", "--verify", "--quiet", "HEAD"); err == nil {
		f.FolderHead = strings.TrimSpace(string(out))
	}
	if out, err := trialGit(ctx, repo, "status", "--porcelain=v1", "--untracked-files=normal"); err == nil {
		f.FolderClean = strings.TrimSpace(string(out)) == ""
	}
	if f.RefState == secupgrade.RefPresent {
		// The index already holds the returned commit's tree.
		_, err := trialGit(ctx, repo, "diff-index", "--cached", "--quiet", rec.Commit, "--")
		f.Applied = err == nil && rec.AppliedAt != ""
	}
	for _, b := range rec.BranchesMade {
		if branchExists(ctx, repo, b) {
			f.Branches = append(f.Branches, b)
		}
	}
	_, ghErr := exec.LookPath("gh")
	f.GH = ghErr == nil
	f.Remotes = readRemotes(ctx, repo)
	f.GitHubRemote = secupgrade.GitHubRemote(f.Remotes)
	name, email := gitIdentity(ctx, repo)
	f.HasIdentity = name != "" && email != ""
	return f
}

// ResultState implements dashapi.UpgradeTrialResults.
func (u *upgradeTrialRunner) ResultState(ctx context.Context, id string) (dashapi.UpgradeResultState, error) {
	rec, err := u.finishedTrial(id)
	if err != nil {
		return dashapi.UpgradeResultState{}, err
	}
	f := u.resultFacts(ctx, rec)
	pkg, _, to := trialChange(rec)
	st := dashapi.UpgradeResultState{
		TrialID: rec.ID, ProjectRoot: rec.ProjectRoot, Ref: rec.Branch, RefState: f.RefState,
		DefaultBranch: secupgrade.DefaultBranch(pkg, to), Branches: f.Branches, GitHubRemote: f.GitHubRemote,
		ResultActions: secupgrade.DecideResult(f),
	}
	if st.Branches == nil {
		st.Branches = []string{}
	}
	// A default already taken gets a number.
	for i := 2; branchExists(ctx, rec.ProjectRoot, st.DefaultBranch) && i < 100; i++ {
		st.DefaultBranch = fmt.Sprintf("%s-%d", secupgrade.DefaultBranch(pkg, to), i)
	}
	if name, email := gitIdentity(ctx, rec.ProjectRoot); name != "" && email != "" {
		st.Identity = name + " <" + email + ">"
	}
	return st, nil
}

// CreateBranch implements dashapi.UpgradeTrialResults: one commit with the
// returned commit's files on the commit the trial started from, made in the
// person's own git name with "Made by Observer's Try this upgrade." in its
// message, as a new branch (never an existing one moved). The working
// folder, HEAD and every other ref are left alone.
func (u *upgradeTrialRunner) CreateBranch(ctx context.Context, id, name string) (dashapi.UpgradeResultDone, error) {
	upgradeResultMu.Lock()
	defer upgradeResultMu.Unlock()
	name = strings.TrimSpace(name)
	if err := secupgrade.CheckBranchName(name); err != nil {
		return dashapi.UpgradeResultDone{}, upgradeResultRefused(err.Error())
	}
	rec, err := u.finishedTrial(id)
	if err != nil {
		return dashapi.UpgradeResultDone{}, err
	}
	repo := rec.ProjectRoot
	if a := secupgrade.DecideResult(u.resultFacts(ctx, rec)); !a.CanBranch {
		return dashapi.UpgradeResultDone{}, upgradeResultRefused(a.BranchWhy)
	}
	if _, err := trialGit(ctx, repo, "check-ref-format", "refs/heads/"+name); err != nil {
		return dashapi.UpgradeResultDone{}, upgradeResultRefused("git does not allow that branch name")
	}
	if branchExists(ctx, repo, name) {
		return dashapi.UpgradeResultDone{}, upgradeResultRefused("a branch named " + name + " already exists; choose another name")
	}
	who, email := gitIdentity(ctx, repo)
	if who == "" || email == "" {
		return dashapi.UpgradeResultDone{}, upgradeResultRefused("git has no name and email for this folder: set them with git config user.name and git config user.email, then try again")
	}
	if !workspace.ValidSHA(rec.Head) {
		return dashapi.UpgradeResultDone{}, upgradeResultRefused("the commit the trial started from is not recorded")
	}
	out, err := trialGit(ctx, repo, "rev-parse", "--verify", "--quiet", rec.Commit+"^{tree}")
	tree := strings.TrimSpace(string(out))
	if err != nil || !workspace.ValidSHA(tree) {
		return dashapi.UpgradeResultDone{}, upgradeResultRefused("the returned commit's files could not be read")
	}
	pkg, from, to := trialChange(rec)
	msg := secupgrade.BranchMessage(rec.Plan.CommitMessage, pkg, from, to)
	env := []string{"GIT_AUTHOR_NAME=" + who, "GIT_AUTHOR_EMAIL=" + email, "GIT_COMMITTER_NAME=" + who, "GIT_COMMITTER_EMAIL=" + email}
	out, err = runReturnGitEnv(ctx, workspace.Step{Argv: []string{
		"git", "-C", repo, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "commit.gpgSign=false",
		"commit-tree", tree, "-p", rec.Head, "-m", msg,
	}, Hardened: true}, env)
	commit := strings.TrimSpace(string(out))
	if err != nil || !workspace.ValidSHA(commit) {
		return dashapi.UpgradeResultDone{}, fmt.Errorf("the branch's commit could not be made: %w", err)
	}
	// The empty old value makes git refuse a branch that appeared meanwhile.
	if _, err := trialGit(ctx, repo, "update-ref", "-m", "Try this upgrade: create a branch", "refs/heads/"+name, commit, ""); err != nil {
		return dashapi.UpgradeResultDone{}, upgradeResultRefused("the branch could not be created (it may exist now): " + err.Error())
	}
	rec, _ = u.finishedTrial(id)
	rec.BranchesMade = append(rec.BranchesMade, name)
	if err := u.write(rec); err != nil && u.logger != nil {
		u.logger.Warn("upgrade trial: the record could not be written", "id", rec.ID, "err", err)
	}
	return dashapi.UpgradeResultDone{
		Branch: name, Commit: commit,
		Words: "Created branch " + name + " with the upgrade, as one commit by " + who + " on " + rec.Head[:12] + ". Your folder and your current branch are as they were.",
	}, nil
}

// ApplyToFolder implements dashapi.UpgradeTrialResults: only when the folder
// is clean and at the commit the trial started from, the returned commit's
// files go into the folder and its index (git read-tree -m -u, which also
// refuses to overwrite a local change); HEAD and the branches are left
// alone, so the change shows as staged.
func (u *upgradeTrialRunner) ApplyToFolder(ctx context.Context, id string) (dashapi.UpgradeResultDone, error) {
	upgradeResultMu.Lock()
	defer upgradeResultMu.Unlock()
	rec, err := u.finishedTrial(id)
	if err != nil {
		return dashapi.UpgradeResultDone{}, err
	}
	if a := secupgrade.DecideResult(u.resultFacts(ctx, rec)); !a.CanApply {
		return dashapi.UpgradeResultDone{}, upgradeResultRefused(a.ApplyWhy)
	}
	repo := rec.ProjectRoot
	if _, err := trialGit(ctx, repo, "read-tree", "-m", "-u", rec.Head, rec.Commit); err != nil {
		return dashapi.UpgradeResultDone{}, upgradeResultRefused("git refused to put the change into your folder, so nothing was changed: " + err.Error())
	}
	rec.AppliedAt = time.Now().UTC().Format(time.RFC3339)
	if err := u.write(rec); err != nil && u.logger != nil {
		u.logger.Warn("upgrade trial: the record could not be written", "id", rec.ID, "err", err)
	}
	return dashapi.UpgradeResultDone{
		Applied: true,
		Words:   "The upgrade is in your folder as staged changes; your commits and branches are as they were. Commit the changes when you are ready.",
	}, nil
}

// Forget implements dashapi.UpgradeTrialResults: the trial's returned ref is
// deleted (only at the commit it holds now). Branches made from it are the
// person's and are kept.
func (u *upgradeTrialRunner) Forget(ctx context.Context, id string) (dashapi.UpgradeResultDone, error) {
	upgradeResultMu.Lock()
	defer upgradeResultMu.Unlock()
	rec, err := u.finishedTrial(id)
	if err != nil {
		return dashapi.UpgradeResultDone{}, err
	}
	if a := secupgrade.DecideResult(u.resultFacts(ctx, rec)); !a.CanForget {
		return dashapi.UpgradeResultDone{}, upgradeResultRefused(a.ForgetWhy)
	}
	out, err := trialGit(ctx, rec.ProjectRoot, "rev-parse", "--verify", "--quiet", rec.Branch)
	at := strings.TrimSpace(string(out))
	if err != nil || !workspace.ValidSHA(at) {
		return dashapi.UpgradeResultDone{}, upgradeResultRefused("there is no ref of this trial to delete")
	}
	if _, err := trialGit(ctx, rec.ProjectRoot, "update-ref", "-d", rec.Branch, at); err != nil {
		return dashapi.UpgradeResultDone{}, fmt.Errorf("the ref could not be deleted: %w", err)
	}
	rec.RefDeleted = true
	if err := u.write(rec); err != nil && u.logger != nil {
		u.logger.Warn("upgrade trial: the record could not be written", "id", rec.ID, "err", err)
	}
	words := "Deleted " + rec.Branch + "."
	if len(rec.BranchesMade) > 0 {
		words += " The branches made from it are kept."
	}
	return dashapi.UpgradeResultDone{Deleted: []string{rec.Branch}, Words: words}, nil
}

// upgradePRScript pushes the branch (no git hooks run) and opens a pull
// request from it with gh; $1 is the folder, $2 the remote, $3 the branch.
const upgradePRScript = `cd -- "$1" || exit 1
printf 'Pushing %s to %s (no git hooks run), then opening a pull request with gh.\n\n' "$3" "$2"
git -c core.hooksPath=/dev/null push -u "$2" "refs/heads/$3:refs/heads/$3" && gh pr create --fill --head "$3"`

// PullRequestArgv implements dashapi.UpgradeTrialResults: the fixed command
// a dashboard terminal runs, for a branch made from this trial, on a
// repository with a GitHub remote, on a machine with gh.
func (u *upgradeTrialRunner) PullRequestArgv(ctx context.Context, id, branch string) ([]string, error) {
	rec, err := u.finishedTrial(id)
	if err != nil {
		return nil, err
	}
	f := u.resultFacts(ctx, rec)
	if a := secupgrade.DecideResult(f); !a.CanPR {
		return nil, upgradeResultRefused(a.PRWhy)
	}
	branch = strings.TrimSpace(branch)
	if branch == "" {
		branch = f.Branches[len(f.Branches)-1]
	}
	if secupgrade.CheckBranchName(branch) != nil || !contains(f.Branches, branch) {
		return nil, upgradeResultRefused("open a pull request from a branch made from this trial")
	}
	if !secupgrade.ValidRemoteName(f.GitHubRemote) {
		return nil, errors.New("the GitHub remote's name is not usable")
	}
	return []string{"sh", "-c", upgradePRScript, "observer-upgrade-pr", rec.ProjectRoot, f.GitHubRemote, branch}, nil
}
