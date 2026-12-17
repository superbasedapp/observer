package secupgrade

import (
	"strings"
	"testing"
)

func TestDecideResult(t *testing.T) {
	const head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	ready := ResultFacts{
		Ref: "refs/observer/sandbox/T1", RefState: RefPresent, TrialHead: head, FolderHead: head, FolderClean: true,
		HasIdentity: true, Remotes: []Remote{{Name: "origin", Host: "gitlab.com"}},
	}
	with := func(f func(*ResultFacts)) ResultFacts {
		c := ready
		f(&c)
		return c
	}
	cases := []struct {
		name                              string
		facts                             ResultFacts
		branch, apply, pr, forget         bool
		applyWhy, prWhy, refWords, appled string
		// The codes the dashboard's fix table is keyed by.
		branchCode, applyCode, prCode, pushRemote string
	}{
		{name: "ready", facts: ready, branch: true, apply: true, forget: true, prWhy: "Its remotes: origin (gitlab.com). A pull request on another host is made there", prCode: ResultNoGitHubRemote, pushRemote: "origin"},
		{name: "folder has changes", facts: with(func(f *ResultFacts) { f.FolderClean = false }), branch: true, forget: true, applyWhy: "changes of its own", prWhy: "no GitHub remote", applyCode: ResultFolderHasChanges, prCode: ResultNoGitHubRemote, pushRemote: "origin"},
		{name: "no git identity", facts: with(func(f *ResultFacts) { f.HasIdentity = false }), apply: true, forget: true, prWhy: "no GitHub remote", branchCode: ResultNoGitIdentity, prCode: ResultNoGitHubRemote, pushRemote: "origin"},
		{name: "no remote at all", facts: with(func(f *ResultFacts) { f.Remotes = nil }), branch: true, apply: true, forget: true, prWhy: "no remote to push", prCode: ResultNoRemote},
		{name: "two remotes, none on GitHub", facts: with(func(f *ResultFacts) {
			f.Remotes = []Remote{{Name: "backup"}, {Name: "upstream", Host: "codeberg.org"}}
		}), branch: true, apply: true, forget: true, prWhy: "Its remotes: backup and upstream (codeberg.org).", prCode: ResultNoGitHubRemote, pushRemote: "backup"},
		{name: "folder moved on", facts: with(func(f *ResultFacts) { f.FolderHead = "bbbb" }), branch: true, forget: true, applyWhy: "no longer at commit aaaaaaaaaaaa", prWhy: "no GitHub remote"},
		{name: "head unreadable", facts: with(func(f *ResultFacts) { f.FolderHead = "" }), branch: true, forget: true, applyWhy: "could not be read", prWhy: "no GitHub remote"},
		{name: "already applied", facts: with(func(f *ResultFacts) { f.Applied, f.FolderClean = true, false }), branch: true, forget: true, applyWhy: "already in your folder", prWhy: "no GitHub remote", appled: "staged changes"},
		{name: "ref removed", facts: with(func(f *ResultFacts) { f.RefState = RefRemoved }), applyWhy: "no longer in the repository", refWords: "no longer in the repository", prWhy: "no GitHub remote"},
		{name: "ref moved", facts: with(func(f *ResultFacts) { f.RefState = RefMoved }), forget: true, applyWhy: "points at another commit", refWords: "points at another commit", prWhy: "no GitHub remote"},
		{name: "nothing came back", facts: with(func(f *ResultFacts) { f.RefState = RefNone }), applyWhy: "Nothing came back", refWords: "Nothing came back", prWhy: "no GitHub remote"},
		{name: "no gh", facts: with(func(f *ResultFacts) { f.GitHubRemote = "origin" }), branch: true, apply: true, forget: true, prWhy: "(gh) is not installed", prCode: ResultNoGH},
		{name: "no branch yet", facts: with(func(f *ResultFacts) { f.GitHubRemote, f.GH = "origin", true }), branch: true, apply: true, forget: true, prWhy: "Create a branch first"},
		{name: "pull request", facts: with(func(f *ResultFacts) {
			f.GitHubRemote, f.GH, f.Branches = "origin", true, []string{"upgrade/ejs-3.1.10"}
		}), branch: true, apply: true, pr: true, forget: true},
		// A branch made before the ref went is still pushed.
		{name: "pull request after the ref went", facts: with(func(f *ResultFacts) {
			f.RefState, f.GitHubRemote, f.GH, f.Branches = RefRemoved, "origin", true, []string{"b"}
		}), pr: true, applyWhy: "no longer in the repository", refWords: "no longer in the repository"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := DecideResult(c.facts)
			if a.CanBranch != c.branch || a.CanApply != c.apply || a.CanPR != c.pr || a.CanForget != c.forget {
				t.Fatalf("branch %v apply %v pr %v forget %v, want %v %v %v %v (%+v)", a.CanBranch, a.CanApply, a.CanPR, a.CanForget, c.branch, c.apply, c.pr, c.forget, a)
			}
			for _, w := range []struct{ got, want string }{{a.ApplyWhy, c.applyWhy}, {a.PRWhy, c.prWhy}, {a.RefWords, c.refWords}, {a.AppliedNote, c.appled}} {
				if (w.want == "") != (w.got == "") || !strings.Contains(w.got, w.want) {
					t.Fatalf("got %q, want it to say %q (%+v)", w.got, w.want, a)
				}
			}
			if c.branchCode != "" && a.BranchCode != c.branchCode || c.applyCode != "" && a.ApplyCode != c.applyCode ||
				c.prCode != "" && (a.PRCode != c.prCode || a.PushRemote != c.pushRemote) {
				t.Fatalf("codes %q %q %q push %q, want %q %q %q push %q", a.BranchCode, a.ApplyCode, a.PRCode, a.PushRemote, c.branchCode, c.applyCode, c.prCode, c.pushRemote)
			}
			if !a.CanBranch && a.BranchWhy == "" {
				t.Fatalf("no branch and no why: %+v", a)
			}
			if !a.CanForget && a.ForgetWhy == "" {
				t.Fatalf("no forget and no why: %+v", a)
			}
		})
	}
}

func TestRemotes(t *testing.T) {
	for _, c := range []struct{ addr, host string }{
		{"git@github.com:acme/app.git", "github.com"},
		{"https://user:secret-token@GitLab.com/acme/app", "gitlab.com"},
		{"ssh://git@codeberg.org:2222/acme/app.git", "codeberg.org"},
		{"/srv/git/app.git", ""},
		{"../app", ""},
		{"file:///srv/git/app.git", ""},
		{"C:/repos/app", ""},
	} {
		if got := RemoteHost(c.addr); got != c.host {
			t.Fatalf("RemoteHost(%q) = %q, want %q", c.addr, got, c.host)
		}
	}
	rs := ParseRemotes("backup\t/srv/app.git (fetch)\nbackup\t/srv/app.git (push)\n" +
		"gh\thttps://user:tok@github.com/acme/app (fetch)\norigin\tgit@github.com:acme/app.git (fetch)\n-x\thttps://example.org/a (fetch)\n")
	if len(rs) != 3 || rs[1].Host != "github.com" || !rs[1].GitHub || rs[0].GitHub {
		t.Fatalf("ParseRemotes = %+v", rs)
	}
	for _, r := range rs {
		if strings.Contains(r.Host, "tok") {
			t.Fatalf("a credential reached the remote's host: %+v", r)
		}
	}
	if GitHubRemote(rs) != "origin" || PushRemote(rs) != "origin" || PushRemote(rs[:2]) != "backup" || GitHubRemote(rs[:1]) != "" {
		t.Fatalf("GitHubRemote %q PushRemote %q", GitHubRemote(rs), PushRemote(rs))
	}
}

func TestResultNames(t *testing.T) {
	for _, c := range []struct{ pkg, to, want string }{
		{"ejs", "3.1.10", "upgrade/ejs-3.1.10"},
		{"@babel/core", "7.24.0", "upgrade/babel-core-7.24.0"},
		{"golang.org/x/net", "v0.23.0", "upgrade/golang.org-x-net-v0.23.0"},
		{"", "", "upgrade/package"},
	} {
		got := DefaultBranch(c.pkg, c.to)
		if got != c.want {
			t.Fatalf("DefaultBranch(%q, %q) = %q, want %q", c.pkg, c.to, got, c.want)
		}
		if err := CheckBranchName(got); err != nil {
			t.Fatalf("the default %q is refused: %v", got, err)
		}
	}
	for _, bad := range []string{"", "-x", "a/../b", "a..b", "x.lock", "a/.b", "a b", "a/", "HEAD", "a~1", "a:b", strings.Repeat("a", MaxBranchName+1)} {
		if CheckBranchName(bad) == nil {
			t.Fatalf("CheckBranchName(%q) passed", bad)
		}
	}
	msg := BranchMessage("Upgrade ejs from 2.7.4 to 3.1.10", "ejs", "2.7.4", "3.1.10")
	if strings.Count(msg, MadeByLine) != 1 || !strings.HasPrefix(msg, "Upgrade ejs from 2.7.4 to 3.1.10\n\n") {
		t.Fatalf("message %q", msg)
	}
	if again := BranchMessage(msg, "ejs", "2.7.4", "3.1.10"); strings.Count(again, MadeByLine) != 1 {
		t.Fatalf("made-by line twice: %q", again)
	}
	if got := BranchMessage("", "ejs", "2.7.4", "3.1.10"); !strings.HasPrefix(got, "Upgrade ejs from 2.7.4 to 3.1.10") {
		t.Fatalf("default message %q", got)
	}
}

func TestFixableFailure(t *testing.T) {
	for _, c := range []struct {
		v    Verdict
		want bool
	}{
		{Verdict{Code: ResultBroke}, true},
		{Verdict{Code: ResultCouldNotRun, FailedPhase: PhaseApply, FailedKind: KindApply}, true},
		{Verdict{Code: ResultCouldNotRun, FailedPhase: PhaseBefore, FailedKind: KindInstall}, false},
		{Verdict{Code: ResultCouldNotRun}, false},
		{Verdict{Code: ResultSame}, false},
		{Verdict{Code: ResultAlreadyFailing}, false},
	} {
		if got := FixableFailure(c.v); got != c.want {
			t.Fatalf("FixableFailure(%+v) = %v, want %v", c.v, got, c.want)
		}
	}
}
