//go:build !sbo_omit_security

package secassesssvc

import (
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessapi"
)

var rerunT0 = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

const (
	rerunSpec = "openapi.yaml"
	rerunBase = "http://127.0.0.1:9000/api/v1"
)

// rerunRun is a finished API access test: the file and address, the accounts it
// had, the record ids it was given, when it ended and what its results say.
func rerunRun(id string, ended time.Time, slots []string, records map[string]string, results ...secassessapi.Result) RerunSource {
	info := APIInfo{Spec: rerunSpec, Base: rerunBase, Records: records}
	for _, s := range slots {
		info.Accounts = append(info.Accounts, APIAccountRec{Slot: s, Label: s})
	}
	run := Run{ID: id, ProjectRootHash: "p1", Runner: &RunnerRecord{Phase: string(secassess.RunnerEnded), EndedAt: ended, API: &info}}
	return RerunSource{Run: run, Info: info, Ended: ended, Results: secassessapi.ResultsFile{Version: secassessapi.ResultsVersion, Spec: rerunSpec, Base: rerunBase, Results: results}}
}

func res(op, check, state, code, words, finding string) secassessapi.Result {
	return secassessapi.Result{Op: op, Check: check, State: state, Code: code, Words: words, Finding: finding}
}

// TestRerunFactsFor: one case per way the newer test can stand to the finding.
// Each case is a finding of the older run (a BOLA on one operation, with a person's
// record id) and a newer test that differs in one thing.
func TestRerunFactsFor(t *testing.T) {
	const op = "GET /orders/{id}"
	found := rerunRun("r1", rerunT0, []string{"a", "b"}, map[string]string{op: "7"}, res(op, "bola", "found", "", "found", "bola-1"))
	since := rerunT0.Add(time.Hour)
	later := rerunT0.Add(2 * time.Hour)
	clear := res(op, "bola", "clear", "", "", "")
	cases := []struct {
		name  string
		all   []RerunSource
		since time.Time
		want  secassess.RerunFacts
	}{
		{"no other test", nil, since, secassess.RerunFacts{Known: true}},
		{"a test that ended before the sighting", []RerunSource{rerunRun("r2", rerunT0.Add(30*time.Minute), []string{"a", "b"}, map[string]string{op: "7"}, clear)}, since, secassess.RerunFacts{Known: true}},
		{"a test of another file", []RerunSource{func() RerunSource {
			s := rerunRun("r2", later, []string{"a", "b"}, map[string]string{op: "7"}, clear)
			s.Info.Spec = "other.yaml"
			return s
		}()}, since, secassess.RerunFacts{Known: true}},
		{"a test of another address", []RerunSource{func() RerunSource {
			s := rerunRun("r2", later, []string{"a", "b"}, map[string]string{op: "7"}, clear)
			s.Info.Base = "http://127.0.0.1:9001/api/v1"
			return s
		}()}, since, secassess.RerunFacts{Known: true}},
		{
			"clear with both accounts and the same record",
			[]RerunSource{rerunRun("r2", later, []string{"a", "b"}, map[string]string{op: "7"}, clear)},
			since,
			secassess.RerunFacts{Known: true, Newer: true, Run: "r2", EndedAt: later.Format(time.RFC3339), State: "clear", SameRecord: true},
		},
		{
			"clear but the sighting is unreadable",
			[]RerunSource{rerunRun("r2", later, []string{"a", "b"}, map[string]string{op: "7"}, clear)},
			time.Time{},
			secassess.RerunFacts{Known: true, Newer: true, Run: "r2", EndedAt: later.Format(time.RFC3339), State: "clear", SameRecord: true},
		},
		{"the latest of two newer tests speaks", []RerunSource{
			rerunRun("r2", later, []string{"a", "b"}, map[string]string{op: "7"}, clear),
			rerunRun("r3", later.Add(time.Hour), []string{"a", "b"}, map[string]string{op: "7"}, res(op, "bola", "found", "", "found again", "bola-1")),
		}, since, secassess.RerunFacts{Known: true, Newer: true, Run: "r3", EndedAt: later.Add(time.Hour).Format(time.RFC3339), State: "found", Words: "found again", SameRecord: true}},
		{
			"no row for the operation",
			[]RerunSource{rerunRun("r2", later, []string{"a", "b"}, nil, res("GET /other", "bola", "clear", "", "", ""))},
			since,
			secassess.RerunFacts{Known: true, Newer: true, Run: "r2", EndedAt: later.Format(time.RFC3339), Missing: true},
		},
		{
			"the operation was skipped as a whole",
			[]RerunSource{rerunRun("r2", later, []string{"a", "b"}, nil, res(op, "all", "skipped", "needs_tick", "skipped words", ""))},
			since,
			secassess.RerunFacts{Known: true, Newer: true, Run: "r2", EndedAt: later.Format(time.RFC3339), State: "skipped", Code: "needs_tick", Words: "skipped words", SameRecord: true},
		},
		{
			"the test ended before the operation",
			[]RerunSource{rerunRun("r2", later, []string{"a", "b"}, nil, res(op, "all", "not_checked", "not_reached", "ended", ""))},
			since,
			secassess.RerunFacts{Known: true, Newer: true, Run: "r2", EndedAt: later.Format(time.RFC3339), State: "not_checked", Code: "not_reached", Words: "ended", Lacking: "", SameRecord: false},
		},
		{
			"the check does not apply now",
			[]RerunSource{rerunRun("r2", later, []string{"a", "b"}, nil, res(op, "bola", "not_applicable", "public", "public", ""))},
			since,
			secassess.RerunFacts{Known: true, Newer: true, Run: "r2", EndedAt: later.Format(time.RFC3339), State: "not_applicable", Code: "public", Words: "public", SameRecord: true},
		},
		{
			"account b was missing",
			[]RerunSource{rerunRun("r2", later, []string{"a"}, map[string]string{op: "7"}, res(op, "bola", "not_checked", "needs_accounts", "add b", ""))},
			since,
			secassess.RerunFacts{Known: true, Newer: true, Run: "r2", EndedAt: later.Format(time.RFC3339), State: "not_checked", Code: "needs_accounts", Words: "add b", Lacking: "account b", SameRecord: true},
		},
		{
			"another record id",
			[]RerunSource{rerunRun("r2", later, []string{"a", "b"}, map[string]string{op: "9"}, clear)},
			since,
			secassess.RerunFacts{Known: true, Newer: true, Run: "r2", EndedAt: later.Format(time.RFC3339), State: "clear"},
		},
		{
			"no record id this time",
			[]RerunSource{rerunRun("r2", later, []string{"a", "b"}, nil, clear)},
			since,
			secassess.RerunFacts{Known: true, Newer: true, Run: "r2", EndedAt: later.Format(time.RFC3339), State: "clear"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := RerunFactsFor("bola-1", found, c.all, c.since)
			if got != c.want {
				t.Errorf("facts\n got %+v\nwant %+v", got, c.want)
			}
		})
	}
	// A finding the older run's results do not name is not known.
	if got := RerunFactsFor("bola-9", found, nil, since); got.Known {
		t.Errorf("a finding no result names was known: %+v", got)
	}
	if got := RerunFactsFor("", found, nil, since); got.Known {
		t.Errorf("an empty finding id was known: %+v", got)
	}
}

// TestLackingAccount: the accounts each check needs, by method.
func TestLackingAccount(t *testing.T) {
	has := func(slots ...string) APIInfo {
		var i APIInfo
		for _, s := range slots {
			i.Accounts = append(i.Accounts, APIAccountRec{Slot: s})
		}
		return i
	}
	cases := []struct {
		name, op, check string
		info            APIInfo
		want            string
	}{
		{"no login needs none", "GET /a", "no_login", has(), ""},
		{"bola needs a and b", "GET /a/{id}", "bola", has("a"), "account b"},
		{"bola with both", "GET /a/{id}", "bola", has("a", "b"), ""},
		{"bola with only b", "GET /a/{id}", "bola", has("b"), "account a"},
		{"bfla on a read needs the admin account", "GET /admin/users", "bfla", has("a"), "the admin account"},
		{"bfla on a read with both", "GET /admin/users", "bfla", has("a", "admin"), ""},
		{"bfla on a write needs only a", "POST /admin/users/{id}/disable", "bfla", has("a"), ""},
		{"bfla on a write without a", "POST /admin/users/{id}/disable", "bfla", has(), "account a"},
	}
	for _, c := range cases {
		if got := lackingAccount(c.info, c.op, c.check); got != c.want {
			t.Errorf("%s: lacking %q, want %q", c.name, got, c.want)
		}
	}
}

// TestRerunSources: only finished tests of the project with readable results are
// sources, oldest first.
func TestRerunSources(t *testing.T) {
	side := NewSideData(t.TempDir())
	mk := func(id string, phase secassess.RunnerPhase, ended time.Time, project string, put bool) Run {
		r := rerunRun(id, ended, []string{"a"}, nil).Run
		r.ProjectRootHash = project
		r.Runner.Phase = string(phase)
		if put {
			if err := PutAPIResults(side, id, secassessapi.ResultsFile{Version: secassessapi.ResultsVersion, Spec: rerunSpec, Base: rerunBase}); err != nil {
				t.Fatal(err)
			}
		}
		return r
	}
	runs := []Run{
		mk("00000000000000a1", secassess.RunnerEnded, rerunT0.Add(2*time.Hour), "p1", true),
		mk("00000000000000a2", secassess.RunnerEnded, rerunT0, "p1", true),
		mk("00000000000000a3", secassess.RunnerRunning, rerunT0, "p1", true),
		mk("00000000000000a4", secassess.RunnerInterrupted, rerunT0, "p1", true),
		mk("00000000000000a5", secassess.RunnerEnded, rerunT0, "p1", false),
		mk("00000000000000a6", secassess.RunnerEnded, rerunT0, "p2", true),
		{ID: "00000000000000a7", ProjectRootHash: "p1"},
	}
	got := RerunSources(runs, side, "p1")
	if len(got) != 2 || got[0].Run.ID != "00000000000000a2" || got[1].Run.ID != "00000000000000a1" {
		ids := []string{}
		for _, g := range got {
			ids = append(ids, g.Run.ID)
		}
		t.Fatalf("sources %v, want [a2 a1] (oldest first)", ids)
	}
}
