//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secupgrade"
)

// TestUpgradeResultActions drives a finished trial's result on a real
// repository: a branch in the person's own git name with the made-by line,
// refused while the folder has changes, the change applied to the folder
// (staged, HEAD unchanged), and the trial's ref deleted with the branch kept.
func TestUpgradeResultActions(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	ctx := context.Background()
	root := t.TempDir()
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	repo := filepath.Join(root, "app")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(repo, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fixtureGit(t, repo, "init", "-q")
	fixtureGit(t, repo, "config", "user.name", "Pat Person")
	fixtureGit(t, repo, "config", "user.email", "pat@example.com")
	write("package.json", `{"dependencies":{"ejs":"^2.7.4"}}`+"\n")
	write("package-lock.json", `{"packages":{"node_modules/ejs":{"version":"2.7.4"}}}`+"\n")
	fixtureGit(t, repo, "add", "-A")
	fixtureGit(t, repo, "commit", "-qm", "base")
	base := fixtureGit(t, repo, "rev-parse", "HEAD")
	// The trial's commit, as the sandbox return leaves it: on the base, only
	// reachable from the trial's ref.
	write("package.json", `{"dependencies":{"ejs":"^3.1.10"}}`+"\n")
	write("package-lock.json", `{"packages":{"node_modules/ejs":{"version":"3.1.10"}}}`+"\n")
	fixtureGit(t, repo, "commit", "-qam", "Upgrade ejs from 2.7.4 to 3.1.10")
	trialCommit := fixtureGit(t, repo, "rev-parse", "HEAD")
	ref := "refs/observer/sandbox/T1"
	fixtureGit(t, repo, "update-ref", ref, trialCommit)
	fixtureGit(t, repo, "reset", "-q", "--hard", base)

	u := &upgradeTrialRunner{observerDir: filepath.Join(root, "obs")}
	rec := dashapi.UpgradeTrial{
		ID: "T1", FindingID: "f1", ProjectRoot: repo, State: "done", Head: base, Branch: ref, Commit: trialCommit,
		Finding: secupgrade.Finding{Ecosystem: "npm", Name: "ejs", Version: "2.7.4", Suggested: "3.1.10"},
		Plan:    secupgrade.Plan{CommitMessage: "Upgrade ejs from 2.7.4 to 3.1.10"},
		Verdict: secupgrade.Verdict{Code: secupgrade.ResultSame},
	}
	if err := u.write(rec); err != nil {
		t.Fatal(err)
	}
	refused := func(err error, says string) {
		t.Helper()
		if !errors.Is(err, dashapi.ErrUpgradeResultRefused) || !strings.Contains(err.Error(), says) {
			t.Fatalf("err %v, want a refusal that says %q", err, says)
		}
	}

	st, err := u.ResultState(ctx, "T1")
	if err != nil {
		t.Fatal(err)
	}
	if st.RefState != secupgrade.RefPresent || !st.CanBranch || !st.CanApply || !st.CanForget || st.CanPR ||
		st.DefaultBranch != "upgrade/ejs-3.1.10" || st.Identity != "Pat Person <pat@example.com>" {
		t.Fatalf("state %+v", st)
	}

	done, err := u.CreateBranch(ctx, "T1", st.DefaultBranch)
	if err != nil {
		t.Fatal(err)
	}
	if got := fixtureGit(t, repo, "log", "-1", "--format=%an <%ae>|%cn|%P|%B", "refs/heads/upgrade/ejs-3.1.10"); !strings.HasPrefix(got, "Pat Person <pat@example.com>|Pat Person|"+base+"|Upgrade ejs") ||
		!strings.Contains(got, secupgrade.MadeByLine) {
		t.Fatalf("branch commit %q", got)
	}
	if fixtureGit(t, repo, "rev-parse", done.Commit+"^{tree}") != fixtureGit(t, repo, "rev-parse", trialCommit+"^{tree}") {
		t.Fatal("the branch does not hold the trial's files")
	}
	if fixtureGit(t, repo, "rev-parse", "HEAD") != base || fixtureGit(t, repo, "status", "--porcelain") != "" {
		t.Fatal("creating a branch changed the folder")
	}
	_, err = u.CreateBranch(ctx, "T1", st.DefaultBranch)
	refused(err, "already exists")
	_, err = u.CreateBranch(ctx, "T1", "-f")
	refused(err, "use letters")
	if st, _ = u.ResultState(ctx, "T1"); len(st.Branches) != 1 || st.DefaultBranch != "upgrade/ejs-3.1.10-2" {
		t.Fatalf("after the branch: %+v", st)
	}

	// A folder with a change of its own is never written to.
	write("notes.txt", "mine\n")
	_, err = u.ApplyToFolder(ctx, "T1")
	refused(err, "changes of its own")
	if err := os.Remove(filepath.Join(repo, "notes.txt")); err != nil {
		t.Fatal(err)
	}

	if _, err := u.ApplyToFolder(ctx, "T1"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(repo, "package-lock.json")); !strings.Contains(string(b), "3.1.10") {
		t.Fatalf("the folder's lock file: %s", b)
	}
	if fixtureGit(t, repo, "rev-parse", "HEAD") != base {
		t.Fatal("apply moved HEAD")
	}
	if got := fixtureGit(t, repo, "status", "--porcelain"); !strings.Contains(got, "M  package-lock.json") {
		t.Fatalf("status after apply %q, want staged changes", got)
	}
	if st, _ = u.ResultState(ctx, "T1"); st.CanApply || st.AppliedNote == "" {
		t.Fatalf("after apply: %+v", st)
	}
	_, err = u.ApplyToFolder(ctx, "T1")
	refused(err, "already in your folder")

	if _, err := u.Forget(ctx, "T1"); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", repo, "rev-parse", "--verify", "--quiet", ref).Output(); err == nil {
		t.Fatalf("the ref is still there: %s", out)
	}
	st, _ = u.ResultState(ctx, "T1")
	if st.RefState != secupgrade.RefRemoved || st.CanBranch || st.CanForget || len(st.Branches) != 1 {
		t.Fatalf("after forget: %+v", st)
	}
	_, err = u.Forget(ctx, "T1")
	refused(err, "no ref of this trial")
}

// TestUpgradeResultWaitsForTheTrial: nothing acts on a trial that is still
// running or unknown.
func TestUpgradeResultWaitsForTheTrial(t *testing.T) {
	ctx := context.Background()
	u := &upgradeTrialRunner{observerDir: t.TempDir()}
	id := "T2"
	u.active.Store(&id)
	if err := u.write(dashapi.UpgradeTrial{ID: id, State: "running"}); err != nil {
		t.Fatal(err)
	}
	for _, try := range []string{id, "nope"} {
		if _, err := u.ResultState(ctx, try); !errors.Is(err, dashapi.ErrUpgradeResultRefused) {
			t.Fatalf("%s: %v", try, err)
		}
		if _, err := u.ApplyToFolder(ctx, try); !errors.Is(err, dashapi.ErrUpgradeResultRefused) {
			t.Fatalf("%s: %v", try, err)
		}
	}
}
