package landingscan

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/delivery"
)

// gitcount_test.go pins the daemon CPU lane's landing-scan rules
// (2026-12-02): a commit's ancestry and remote reachability are asked once
// per state of the refs they depend on, a failed pass is not retried before
// PollInterval unless HEAD or FETCH_HEAD moved, and every answer is still
// re-asked once its evidence moves.

// countCalls counts recorded git calls whose argv starts with prefix.
func (f *fakeGit) countCalls(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if _, line, ok := strings.Cut(c, ": "); ok && strings.HasPrefix(line, prefix) {
			n++
		}
	}
	return n
}

// setAnswer replaces (or adds) the answer for prefix.
func (f *fakeGit) setAnswer(a fakeAnswer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.answers {
		if f.answers[i].prefix == a.prefix {
			f.answers[i] = a
			return
		}
	}
	f.answers = append([]fakeAnswer{a}, f.answers...)
}

func twentyUnlanded(now time.Time) []delivery.Commit {
	var out []delivery.Commit
	for i := 0; i < 20; i++ {
		out = append(out, delivery.Commit{
			ID: int64(i + 1), SHA: fmt.Sprintf("%040x", i+1), AIContributor: true, Reachable: true,
			CommittedAt: now.Add(-time.Hour), PatchFPState: delivery.FPOK, PatchFP: "fp",
		})
	}
	return out
}

func landingGit(tip string) *fakeGit {
	return &fakeGit{answers: []fakeAnswer{
		{prefix: "config --get-regexp", out: "remote.origin.url https://github.com/o/r.git\n"},
		{prefix: "symbolic-ref --quiet refs/remotes/origin/HEAD", out: "refs/remotes/origin/main\n"},
		{prefix: "rev-parse --verify --quiet refs/remotes/origin/main^{commit}", out: tip + "\n"},
		{prefix: "for-each-ref --format=%(objectname) %(refname) refs/remotes/", out: tip + " refs/remotes/origin/main\n"},
		{prefix: "merge-base --is-ancestor", code: 1},
		{prefix: "for-each-ref --count=1", out: ""},
		{prefix: "for-each-ref --count=", out: ""},
		{prefix: "log --format", out: ""},
	}}
}

const (
	predAncestorArgv  = "merge-base --is-ancestor"
	predReachableArgv = "for-each-ref --count=1 --format=%(refname) --contains"
)

// TestRunAsksEachCommitOncePerEvidenceState walks the evidence table: each
// row is what changes before the next pass (past PollInterval, so the
// throttle lets it run) and how many ancestry / reachability calls it may
// make for the 20 unlanded commits.
func TestRunAsksEachCommitOncePerEvidenceState(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name          string
		change        func(g *fakeGit)
		wantAncestor  int
		wantReachable int
	}{
		{"nothing moved: every answer cached", func(*fakeGit) {}, 0, 0},
		{"the default ref moved: ancestry and reachability asked again", func(g *fakeGit) {
			g.setAnswer(fakeAnswer{prefix: "rev-parse --verify --quiet refs/remotes/origin/main^{commit}", out: shaB + "\n"})
			g.setAnswer(fakeAnswer{prefix: "for-each-ref --format=%(objectname) %(refname) refs/remotes/", out: shaB + " refs/remotes/origin/main\n"})
		}, 20, 20},
		{"only another remote-tracking ref moved: reachability asked again", func(g *fakeGit) {
			g.setAnswer(fakeAnswer{
				prefix: "for-each-ref --format=%(objectname) %(refname) refs/remotes/",
				out:    shaD + " refs/remotes/origin/main\n" + shaA + " refs/remotes/origin/feature\n",
			})
		}, 0, 20},
		{"the ref listing fails: reachability uncached, ancestry still cached", func(g *fakeGit) {
			g.setAnswer(fakeAnswer{prefix: "for-each-ref --format=%(objectname) %(refname) refs/remotes/", code: 128})
		}, 0, 20},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			now := time.Now().UTC()
			g := landingGit(shaD)
			st := &fakeStore{commits: twentyUnlanded(now)}
			o := st.options(g, now)
			clock := now
			o.Now = func() time.Time { return clock }
			step := New(o)
			ctx := context.Background()
			target := Target{ProjectID: 1, RootPath: "/r", HeadSHA: shaA}
			if _, err := step.Run(ctx, target); err != nil {
				t.Fatal(err)
			}
			if a, r := g.countCalls(predAncestorArgv), g.countCalls(predReachableArgv); a != 20 || r != 20 {
				t.Fatalf("first pass: ancestry %d, reachability %d; want 20 each", a, r)
			}
			tc.change(g)
			clock = clock.Add(step.opts.PollInterval)
			a0, r0 := g.countCalls(predAncestorArgv), g.countCalls(predReachableArgv)
			res, err := step.Run(ctx, target)
			if err != nil || res.Skipped {
				t.Fatalf("second pass: %+v %v", res, err)
			}
			if a := g.countCalls(predAncestorArgv) - a0; a != tc.wantAncestor {
				t.Errorf("ancestry calls = %d, want %d", a, tc.wantAncestor)
			}
			if r := g.countCalls(predReachableArgv) - r0; r != tc.wantReachable {
				t.Errorf("reachability calls = %d, want %d", r, tc.wantReachable)
			}
			if len(st.saved) != 40 {
				t.Errorf("saved landings = %d, want both passes' 20", len(st.saved))
			}
		})
	}
}

// TestRunFailedPassWaitsForPollInterval: a pass that fails part way is not
// re-run by the next scan tick while nothing moved.
func TestRunFailedPassWaitsForPollInterval(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	g := landingGit(shaD)
	st := &fakeStore{commits: twentyUnlanded(now)}
	o := st.options(g, now)
	o.PullRequests = func(context.Context, int64, time.Time) ([]delivery.PullRequest, error) {
		return nil, fmt.Errorf("store busy")
	}
	clock := now
	o.Now = func() time.Time { return clock }
	step := New(o)
	ctx := context.Background()
	target := Target{ProjectID: 1, RootPath: "/r", HeadSHA: shaA}
	if _, err := step.Run(ctx, target); err == nil {
		t.Fatal("the failing pass reported no error")
	}
	calls := len(g.calls)
	clock = clock.Add(30 * time.Second) // the next commit-scan tick
	res, _ := step.Run(ctx, target)
	if !res.Skipped {
		t.Fatal("a failed pass was re-run on the next tick with nothing moved")
	}
	if extra := len(g.calls) - calls; extra > 1 {
		t.Fatalf("the throttled tick made %d git calls, want at most the FETCH_HEAD lookup", extra)
	}
	if res, _ := step.Run(ctx, Target{ProjectID: 1, RootPath: "/r", HeadSHA: shaB}); res.Skipped {
		t.Fatal("a moved HEAD was throttled after a failed pass")
	}
}

// TestRunAsksAncestryAboutTheTipItKeysOn pins review finding 5 (2026-12-02):
// ancestry is asked about the tip sha the pass read, not the ref name, so
// the cached answer is exactly what git was asked. Outcome: the default ref
// moves, and a commit that landed on the NEW tip is reported landed.
func TestRunAsksAncestryAboutTheTipItKeysOn(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	g := landingGit(shaD)
	g.setAnswer(fakeAnswer{prefix: "log --ancestry-path", out: ""})
	commits := twentyUnlanded(now)[:1]
	st := &fakeStore{commits: commits}
	o := st.options(g, now)
	clock := now
	o.Now = func() time.Time { return clock }
	step := New(o)
	ctx := context.Background()
	target := Target{ProjectID: 1, RootPath: "/r", HeadSHA: shaA}

	if _, err := step.Run(ctx, target); err != nil {
		t.Fatal(err)
	}
	for _, l := range st.saved {
		if l.Status == delivery.StatusLanded {
			t.Fatalf("first pass: %+v landed on a tip that does not hold it", l)
		}
	}
	for _, c := range g.calls {
		if strings.Contains(c, predAncestorArgv) && !strings.HasSuffix(c, " "+shaD) {
			t.Fatalf("ancestry asked about something other than the tip read: %s", c)
		}
	}

	// The ref moves to shaB, which holds the commit (git is asked about shaB
	// itself; a question about the ref name would match no answer below).
	g.setAnswer(fakeAnswer{prefix: "rev-parse --verify --quiet refs/remotes/origin/main^{commit}", out: shaB + "\n"})
	g.setAnswer(fakeAnswer{prefix: "for-each-ref --format=%(objectname) %(refname) refs/remotes/", out: shaB + " refs/remotes/origin/main\n"})
	g.setAnswer(fakeAnswer{prefix: predAncestorArgv + " " + commits[0].SHA + " " + shaB, out: ""})
	clock = clock.Add(step.opts.PollInterval)
	st.mu.Lock()
	st.saved = nil
	st.mu.Unlock()
	if res, err := step.Run(ctx, target); err != nil || res.Skipped {
		t.Fatalf("second pass: %+v %v", res, err)
	}
	if len(st.saved) != 1 || st.saved[0].Status != delivery.StatusLanded {
		t.Fatalf("after the ref moved onto a tip holding the commit: saved = %+v, want one landed", st.saved)
	}
}
