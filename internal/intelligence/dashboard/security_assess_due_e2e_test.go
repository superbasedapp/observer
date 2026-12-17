//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/models"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// dueE2EEnv gates the end-to-end test of the Due reminder (lane A8): it builds
// real git repositories and drives the real dashboard routes. It needs git and
// nothing else (no bubblewrap, no network); the Overview check also uses node
// when it is installed.
const dueE2EEnv = "OBSERVER_SECASSESS_DUE_E2E"

// The clock of the test: the server's `now` is this value, moved by the steps
// below, so no step sleeps. The pen test ran 41 days before it.
var (
	dueE2ENow   = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	dueE2ERunAt = time.Date(2026, 11, 4, 9, 0, 0, 0, time.UTC)
)

// dueRepo is a real git repository with made-up dates.
type dueRepo struct {
	t   *testing.T
	dir string
}

func newDueRepo(t *testing.T, dir string) *dueRepo {
	t.Helper()
	r := &dueRepo{t: t, dir: dir}
	r.git("", "init", "-q", "-b", "main")
	return r
}

// git runs one git command in the repository with the date as author and
// committer date (a tag made by it carries the same date).
func (r *dueRepo) git(date string, args ...string) string {
	r.t.Helper()
	full := append([]string{"-c", "user.name=Due E2E", "-c", "user.email=due@example.com", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if date != "" {
		cmd.Env = append(cmd.Env, "GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *dueRepo) commit(date, msg string) { r.git(date, "commit", "-q", "--allow-empty", "-m", msg) }

// annotated makes an annotated tag dated date on the current commit.
func (r *dueRepo) annotated(date, name string) {
	r.git(date, "tag", "-a", name, "-m", "release "+name)
}

// lightweight makes a lightweight tag: its date is the commit's.
func (r *dueRepo) lightweight(name string) { r.git("", "tag", name) }

func (r *dueRepo) deleteTag(name string) { r.git("", "tag", "-d", name) }

// dueSnap is one answer of the Due list, kept to check the Overview line later.
type dueSnap struct {
	Label   string          `json:"label"`
	WantDue int             `json:"want_due"`
	Body    json.RawMessage `json:"body"`
}

// dueE2E drives the real routes of one server over a real run record.
type dueE2E struct {
	t     *testing.T
	h     *relaxHarness
	hold  *llmrtHold
	clock *time.Time
	snaps []dueSnap
}

func (d *dueE2E) setConfig(body string) {
	d.t.Helper()
	if err := os.WriteFile(d.h.s.opts.ConfigPath, []byte("[guard]\nenabled = true\nmode = \"enforce\"\n\n[security.assessments]\n"+body), 0o600); err != nil {
		d.t.Fatal(err)
	}
}

// request sends one request through the full handler as who ("human_dashboard"
// is a person's click in the dashboard; dashapi.InitiatorAgent is a process an
// agent started).
func (d *dueE2E) request(who, method, path string, body any) *httptest.ResponseRecorder {
	d.t.Helper()
	d.hold.caller = who
	var req *http.Request
	if method == http.MethodPost {
		raw, err := json.Marshal(body)
		if err != nil {
			d.t.Fatal(err)
		}
		req = armLocalWrite(httptest.NewRequest(method, "http://127.0.0.1:8080"+path, strings.NewReader(string(raw))))
	} else {
		req = httptest.NewRequest(method, "http://127.0.0.1:8080"+path, nil)
	}
	rec := httptest.NewRecorder()
	d.hold.handler.ServeHTTP(rec, req)
	return rec
}

// list reads the Due list as a person and keeps the answer for the Overview
// check; wantDue is how many projects the step expects to show as Due.
func (d *dueE2E) list(label string, wantDue int) securityAssessDueJS {
	d.t.Helper()
	rec := d.request("human_dashboard", http.MethodGet, "/api/security/assessments/due", nil)
	if rec.Code != http.StatusOK {
		d.t.Fatalf("%s: GET due: %d %s", label, rec.Code, rec.Body)
	}
	var out securityAssessDueJS
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		d.t.Fatalf("%s: %v (%s)", label, err, rec.Body)
	}
	d.snaps = append(d.snaps, dueSnap{Label: label, WantDue: wantDue, Body: append(json.RawMessage(nil), rec.Body.Bytes()...)})
	return out
}

// project is the test project's entry (ok false when it is not listed).
func (d *dueE2E) project(label string, wantDue int) (securityAssessDueProjectJS, bool) {
	d.t.Helper()
	out := d.list(label, wantDue)
	n := 0
	var found securityAssessDueProjectJS
	ok := false
	for _, p := range out.Projects {
		if p.Verdict.State == secassess.DueStateDue {
			n++
		}
		if p.Hash == d.h.hash {
			found, ok = p, true
		}
	}
	if n != wantDue {
		d.t.Fatalf("%s: %d projects are Due, want %d: %+v", label, n, wantDue, out.Projects)
	}
	return found, ok
}

// expect reads the project and checks the verdict's state, code and chip words.
func (d *dueE2E) expect(label, state, code, why string) securityAssessDueProjectJS {
	d.t.Helper()
	wantDue := 0
	if state == secassess.DueStateDue {
		wantDue = 1
	}
	p, ok := d.project(label, wantDue)
	if !ok {
		d.t.Fatalf("%s: the project is not listed", label)
	}
	v := p.Verdict
	if v.State != state || v.Code != code || v.Why != why {
		d.t.Fatalf("%s: state=%q code=%q why=%q, want state=%q code=%q why=%q (words: %s)", label, v.State, v.Code, v.Why, state, code, why, v.Words)
	}
	d.t.Logf("%-46s state=%-9s code=%-14s chip=%q", label, v.State, v.Code, v.Why)
	return p
}

func (d *dueE2E) change(who, action string) *httptest.ResponseRecorder {
	return d.request(who, http.MethodPost, "/api/security/assessments/due/reminder", map[string]string{"project": d.h.hash, "action": action})
}

func (d *dueE2E) runCount() int {
	d.t.Helper()
	runs, err := d.h.runs.AllErr()
	if err != nil {
		d.t.Fatal(err)
	}
	return len(runs)
}

// TestSecurityAssessDueE2E drives the Due reminder against real git
// repositories and the real dashboard routes (lane A8). Every date is made up
// and the server's clock is moved, so no step waits. The steps are in order:
// each one changes the repository, the settings or the clock and reads the
// answer a person's browser would read.
func TestSecurityAssessDueE2E(t *testing.T) {
	if os.Getenv(dueE2EEnv) == "" {
		t.Skip("set " + dueE2EEnv + "=1 to run the Due reminder end to end (needs git)")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}

	h := newRelaxHarness(t, "due_after_days = 0\n")
	hold := newLLMRTHold(t, h)
	clock := dueE2ENow
	h.s.now = func() time.Time { return clock }
	hold.handler = h.s.Handler()
	d := &dueE2E{t: t, h: h, hold: hold, clock: &clock}
	repo := newDueRepo(t, h.root)

	// One earlier pen test of three named addresses, with the sub-agents choice
	// on, run on 2026-11-04 (41 days before the clock).
	run := secassesssvc.Run{
		ID: secassesssvc.NewRunID(), Kind: string(secassess.PentestLocal), Tool: "claude-code",
		ProjectRootHash: h.hash, ProjectName: "due-e2e", Phase: secassesssvc.PhaseStarted,
		Target: "http://localhost:3000/", Start: "npm run dev", Prepare: true, SubAgents: true,
		Addresses: []secassesssvc.RunAddress{
			{Name: "web", URL: "http://localhost:3000/", Start: "npm run dev"},
			{Name: "api", URL: "http://localhost:4000/", Start: "npm run api"},
			{Name: "admin", URL: "http://localhost:5000/", Start: ""},
		},
		CreatedAt: dueE2ERunAt, ConfirmedAt: dueE2ERunAt,
		// Its result was checked and kept: only such a run counts as the last pen test.
		Validation: &secassesssvc.ValidationRecord{State: string(secassess.ValidationValid), At: dueE2ERunAt},
	}
	if _, err := h.runs.Record(run, dueE2ERunAt); err != nil {
		t.Fatal(err)
	}
	if got := d.runCount(); got != 1 {
		t.Fatalf("seed: %d runs, want 1", got)
	}

	// An older release: nothing newer than the pen test.
	repo.commit("2026-10-01T09:00:00+0000", "first release")
	repo.annotated("2026-10-01T09:00:00+0000", "v1.0.0")
	t.Run("release_older_than_the_run_is_not_due", func(t *testing.T) {
		d.t = t
		d.expect("annotated v1.0.0 (Oct 1) before the run", secassess.DueStateNotDue, secassess.DueUpToDate, "")
	})

	t.Run("annotated_tag_newer_than_the_run", func(t *testing.T) {
		d.t = t
		repo.commit("2026-11-20T09:00:00+0000", "second release")
		repo.annotated("2026-11-20T09:00:00+0000", "v1.1.0")
		p := d.expect("annotated v1.1.0 (Nov 20) after the run", secassess.DueStateDue, secassess.DueRelease, "a newer release v1.1.0 exists")
		if want := "A newer release v1.1.0 exists since the last pen test, which ran 41 days ago."; p.Verdict.Words != want {
			t.Fatalf("words = %q, want %q", p.Verdict.Words, want)
		}
		if p.LastRunID != run.ID || p.Verdict.Tag != "v1.1.0" || p.Verdict.Days != 41 {
			t.Fatalf("project = %+v", p)
		}
	})

	t.Run("lightweight_tag_newer_than_the_run", func(t *testing.T) {
		d.t = t
		repo.deleteTag("v1.1.0")
		d.expect("annotated v1.1.0 removed", secassess.DueStateNotDue, secassess.DueUpToDate, "")
		repo.commit("2026-12-01T09:00:00+0000", "third release")
		repo.lightweight("v1.2.0")
		d.expect("lightweight v1.2.0 (commit dated Dec 1)", secassess.DueStateDue, secassess.DueRelease, "a newer release v1.2.0 exists")
	})

	t.Run("a_tag_on_a_side_branch_does_not_count", func(t *testing.T) {
		d.t = t
		repo.deleteTag("v1.2.0")
		repo.git("", "checkout", "-q", "-b", "side")
		repo.commit("2026-12-05T09:00:00+0000", "side work")
		repo.annotated("2026-12-05T09:00:00+0000", "v9.0.0")
		repo.git("", "checkout", "-q", "main")
		// v9.0.0 exists, newer than the run, and is not reachable from HEAD.
		if got := repo.git("", "tag", "--list", "v9.0.0"); got != "v9.0.0" {
			t.Fatalf("the side-branch tag was not made: %q", got)
		}
		d.expect("v9.0.0 only on a side branch", secassess.DueStateNotDue, secassess.DueUpToDate, "")
	})

	t.Run("no_tags_is_due_only_by_days", func(t *testing.T) {
		d.t = t
		repo.deleteTag("v1.0.0")
		repo.deleteTag("v9.0.0")
		p := d.expect("no tags, days rule off", secassess.DueStateNotDue, secassess.DueNoTags, "")
		if !strings.Contains(p.Verdict.Words, "only the days setting applies") {
			t.Fatalf("words = %q", p.Verdict.Words)
		}
		d.setConfig("due_after_days = 30\n")
		d.expect("no tags, 30 days, run 41 days ago", secassess.DueStateDue, secassess.DueDays, "last pen test 41 days ago")
	})

	t.Run("days_rule_moves_with_the_clock", func(t *testing.T) {
		d.t = t
		d.setConfig("due_after_days = 60\n")
		d.expect("60 days, run 41 days ago", secassess.DueStateNotDue, secassess.DueNoTags, "")
		clock = dueE2ERunAt.Add(59 * 24 * time.Hour)
		d.expect("60 days, clock at day 59", secassess.DueStateNotDue, secassess.DueNoTags, "")
		clock = dueE2ERunAt.Add(60*24*time.Hour + time.Hour)
		d.expect("60 days, clock at day 60", secassess.DueStateDue, secassess.DueDays, "last pen test 60 days ago")
		clock = dueE2ENow
		d.setConfig("due_after_days = 30\n")
	})

	t.Run("remind_me_later_hides_it_for_7_days_and_survives_a_restart", func(t *testing.T) {
		d.t = t
		d.expect("before Remind me later", secassess.DueStateDue, secassess.DueDays, "last pen test 41 days ago")
		rec := d.change("human_dashboard", secassess.DueActionLater)
		if rec.Code != http.StatusOK {
			t.Fatalf("Remind me later: %d %s", rec.Code, rec.Body)
		}
		var res securityAssessDueResultJS
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		until := clock.Add(7 * 24 * time.Hour).Format(time.RFC3339)
		if res.RemindUntil != until || !res.OK {
			t.Fatalf("answer = %+v, want remind_until %s", res, until)
		}
		p := d.expect("right after Remind me later", secassess.DueStateReminded, secassess.DueRemindedLater, "last pen test 41 days ago")
		if p.RemindUntil != until || p.Verdict.HiddenCode != secassess.DueDays {
			t.Fatalf("project = %+v", p)
		}

		// A restart: a new server over the same files, with the same clock.
		fresh, err := New(h.s.opts)
		if err != nil {
			t.Fatal(err)
		}
		fresh.now = func() time.Time { return clock }
		h.s = fresh
		hold.handler = fresh.Handler()
		if raw, err := os.ReadFile(secassesssvc.DuePath(h.s.opts.DBPath)); err != nil || !strings.Contains(string(raw), h.hash) {
			t.Fatalf("the note file: %v %q", err, raw)
		}
		d.expect("after a server restart", secassess.DueStateReminded, secassess.DueRemindedLater, "last pen test 41 days ago")

		clock = dueE2ENow.Add(6 * 24 * time.Hour)
		d.expect("clock +6 days (still hidden)", secassess.DueStateReminded, secassess.DueRemindedLater, "last pen test 47 days ago")
		clock = dueE2ENow.Add(7*24*time.Hour + time.Minute)
		d.expect("clock +7 days and a minute (shown again)", secassess.DueStateDue, secassess.DueDays, "last pen test 48 days ago")
		clock = dueE2ENow
	})

	t.Run("turn_off_hides_it_and_settings_turn_it_back_on", func(t *testing.T) {
		d.t = t
		if rec := d.change("human_dashboard", secassess.DueActionShow); rec.Code != http.StatusOK {
			t.Fatalf("show: %d %s", rec.Code, rec.Body)
		}
		d.expect("Show it now clears the snooze", secassess.DueStateDue, secassess.DueDays, "last pen test 41 days ago")
		if rec := d.change("human_dashboard", secassess.DueActionOff); rec.Code != http.StatusOK {
			t.Fatalf("Turn off: %d %s", rec.Code, rec.Body)
		}
		p := d.expect("after Turn off", secassess.DueStateOff, secassess.DueTurnedOff, "last pen test 41 days ago")
		if !p.Off {
			t.Fatalf("project = %+v", p)
		}
		clock = dueE2ENow.Add(400 * 24 * time.Hour)
		d.expect("a year later it is still off", secassess.DueStateOff, secassess.DueTurnedOff, "last pen test 441 days ago")
		clock = dueE2ENow
		// The Settings page lists the project and its undo is the "on" action.
		if rec := d.change("human_dashboard", secassess.DueActionOn); rec.Code != http.StatusOK {
			t.Fatalf("Turn it back on: %d %s", rec.Code, rec.Body)
		}
		d.expect("after the Settings page turns it back on", secassess.DueStateDue, secassess.DueDays, "last pen test 41 days ago")
	})

	t.Run("a_project_with_no_run_follows_due_without_run", func(t *testing.T) {
		d.t = t
		// A second project folder the node knows, with no pen test run.
		other := t.TempDir()
		if _, err := store.New(h.s.db()).Ingest(context.Background(), []models.ToolEvent{{
			SourceFile: "f2", SourceEventID: "e2", SessionID: "sB", ProjectRoot: other,
			Timestamp: time.Now().UTC().Add(-time.Hour), Tool: models.ToolClaudeCode,
			ActionType: models.ActionReadFile, Target: "b.go", Success: true,
		}}, nil, store.IngestOptions{}); err != nil {
			t.Fatal(err)
		}
		otherHash := secposture.ProjectRootHash(other)
		find := func(label string, wantDue int) (securityAssessDueProjectJS, bool) {
			out := d.list(label, wantDue)
			for _, p := range out.Projects {
				if p.Hash == otherHash {
					return p, true
				}
			}
			return securityAssessDueProjectJS{}, false
		}
		if _, ok := find("no run, due_without_run off", 1); ok {
			t.Fatal("a project with no pen test and due_without_run off is listed")
		}
		d.t.Logf("%-46s not listed", "no run, due_without_run off")
		d.setConfig("due_after_days = 30\ndue_without_run = true\n")
		p, ok := find("no run, due_without_run on", 2)
		if !ok || p.Verdict.State != secassess.DueStateDue || p.Verdict.Code != secassess.DueNoRun || p.Verdict.Why != "no pen test yet" {
			t.Fatalf("project = %+v ok=%v", p, ok)
		}
		d.t.Logf("%-46s state=%-9s code=%-14s chip=%q", "no run, due_without_run on", p.Verdict.State, p.Verdict.Code, p.Verdict.Why)
		d.setConfig("due_after_days = 30\n")
	})

	t.Run("prepare_the_same_plan_returns_the_plan_and_starts_nothing", func(t *testing.T) {
		d.t = t
		before := d.runCount()
		rec := d.request("human_dashboard", http.MethodGet, "/api/security/assessments/due/plan?project="+h.hash, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("plan: %d %s", rec.Code, rec.Body)
		}
		var plan securityAssessDuePlanJS
		if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
			t.Fatal(err)
		}
		t.Logf("plan: kind=%s has_plan=%v last_run=%s target=%s name=%q start=%q prepare=%v sub_agents=%v was=%v",
			plan.Kind, plan.HasPlan, plan.LastRunID, plan.Target, plan.TargetName, plan.Start, plan.Prepare, plan.SubAgents, plan.SubAgentsWas)
		for _, a := range plan.Addresses {
			t.Logf("plan address: name=%q url=%s start=%q", a.Name, a.URL, a.Start)
		}
		for _, n := range plan.Notes {
			t.Logf("plan note: %s", n)
		}
		want := []securityAssessAddress{
			{Name: "web", URL: "http://localhost:3000/", Start: "npm run dev"},
			{Name: "api", URL: "http://localhost:4000/", Start: "npm run api"},
			{Name: "admin", URL: "http://localhost:5000/", Start: securityAssessNone},
		}
		if !plan.HasPlan || plan.LastRunID != run.ID || plan.Kind != string(secassess.PentestLocal) || !plan.Prepare || plan.Start != "npm run dev" || plan.TargetName != "web" {
			t.Fatalf("plan = %+v", plan)
		}
		if !reflect.DeepEqual(plan.Addresses, want) {
			t.Fatalf("addresses = %+v, want %+v", plan.Addresses, want)
		}
		if plan.SubAgents || !plan.SubAgentsWas {
			t.Fatalf("sub-agents must be off in the plan and say the last run had them on: %+v", plan)
		}
		saidSubAgents := false
		for _, n := range plan.Notes {
			if strings.Contains(n, "sub-agents are off in this plan") {
				saidSubAgents = true
			}
		}
		if !saidSubAgents {
			t.Fatalf("no note about the sub-agents choice: %v", plan.Notes)
		}
		if after := d.runCount(); after != before {
			t.Fatalf("the plan route started a run: %d runs before, %d after", before, after)
		}
		if p := hold.pending.List(); len(p) != 0 {
			t.Fatalf("the plan route left a held launch: %+v", p)
		}
		noLaunch(t, h)
	})

	t.Run("an_agent_is_held_and_cannot_confirm", func(t *testing.T) {
		d.t = t
		before := d.runCount()
		for _, action := range []string{secassess.DueActionLater, secassess.DueActionOff} {
			rec := d.change(dashapi.InitiatorAgent, action)
			var resp struct {
				Code    string                `json:"code"`
				Pending dashapi.PendingLaunch `json:"pending"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &resp)
			if rec.Code != http.StatusAccepted || resp.Code != dashapi.PendingCodeConfirmRequired || resp.Pending.ID == "" {
				t.Fatalf("agent %q: %d %s", action, rec.Code, rec.Body)
			}
			t.Logf("agent asks %-5s -> %d code=%s hold=%s", action, rec.Code, resp.Code, resp.Pending.ID)
			p, _ := d.project("after the agent asked "+action, 1)
			if p.Verdict.State != secassess.DueStateDue || p.RemindUntil != "" || p.Off {
				t.Fatalf("the agent's ask changed the note before a person confirmed: %+v", p)
			}
			refused := hold.confirm(resp.Pending.ID, dashapi.InitiatorAgent)
			if refused.Code != http.StatusForbidden {
				t.Fatalf("an agent's confirm of %q: %d %s", action, refused.Code, refused.Body)
			}
			t.Logf("agent confirms its own %-5s -> %d", action, refused.Code)
			p, _ = d.project("after the agent's confirm was refused", 1)
			if p.Verdict.State != secassess.DueStateDue {
				t.Fatalf("the refused confirm changed the note: %+v", p)
			}
		}
		// The held cards say what they change and that nothing starts.
		for _, c := range hold.listed() {
			joined := ""
			for _, det := range c.Details {
				joined += det.Label + ": " + det.Value + "\n"
			}
			if !strings.Contains(joined, "Starts nothing") {
				t.Fatalf("a held card does not say it starts nothing: %+v", c)
			}
		}
		// A person can confirm one, and then the note changes.
		cards := hold.listed()
		if len(cards) != 2 {
			t.Fatalf("held cards = %d, want 2", len(cards))
		}
		var laterID string
		for _, c := range cards {
			for _, det := range c.Details {
				if det.Label == "What it changes" && strings.Contains(det.Value, "7 days") {
					laterID = c.ID
				}
			}
		}
		if laterID == "" {
			t.Fatalf("no card for Remind me later: %+v", cards)
		}
		if ok := hold.confirm(laterID, "human_dashboard"); ok.Code != http.StatusOK {
			t.Fatalf("a person's confirm: %d %s", ok.Code, ok.Body)
		}
		d.expect("after a person confirmed the held Remind me later", secassess.DueStateReminded, secassess.DueRemindedLater, "last pen test 41 days ago")
		if after := d.runCount(); after != before {
			t.Fatalf("a held reminder started a run: %d before, %d after", before, after)
		}
		if rec := d.change("human_dashboard", secassess.DueActionShow); rec.Code != http.StatusOK {
			t.Fatalf("show: %d %s", rec.Code, rec.Body)
		}
	})

	t.Run("nothing_started_from_the_due_state", func(t *testing.T) {
		d.t = t
		if got := d.runCount(); got != 1 {
			t.Fatalf("%d runs in the run record after every step, want only the seeded one", got)
		}
		noLaunch(t, h)
		if p := hold.pending.List(); len(p) != 1 {
			// The one left is the agent's Turn off, which nobody confirmed.
			t.Fatalf("held cards left = %d, want the agent's unconfirmed Turn off", len(p))
		}
	})

	t.Run("overview_line_follows_the_chip", func(t *testing.T) {
		d.t = t
		overviewLineCheck(t, d.snaps)
	})
}

// noLaunch fails when the fake launch manager was asked to start anything.
func noLaunch(t *testing.T, h *relaxHarness) {
	t.Helper()
	if !reflect.DeepEqual(h.lm.lastFreshSpec, FreshLaunchSpec{}) || !reflect.DeepEqual(h.lm.lastSpec, LaunchSpec{}) || !reflect.DeepEqual(h.lm.lastGUISpec, GUILaunchSpec{}) {
		t.Fatalf("a launch reached the launch manager: fresh=%+v spec=%+v gui=%+v", h.lm.lastFreshSpec, h.lm.lastSpec, h.lm.lastGUISpec)
	}
}

// overviewLineCheck runs the web code that draws the Overview reminder line
// (web/src/lib/secAssessDue.ts, dueOverviewParts) over every answer the server
// gave in the steps above and checks that the line names exactly the projects
// the server called Due: it appears when a chip does and goes when it goes.
func overviewLineCheck(t *testing.T, snaps []dueSnap) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed: the Overview line was not checked here")
	}
	web, err := filepath.Abs(filepath.Join("..", "..", "..", "web"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "snaps.json")
	raw, err := json.Marshal(snaps)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "overview.mjs")
	src := `import fs from "node:fs";
import { dueOverviewParts, dueChipWords } from ` + jsString(filepath.Join(web, "src", "lib", "secAssessDue.ts")) + `;
const snaps = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const out = snaps.map((s) => {
  const parts = dueOverviewParts(s.body);
  return { label: s.label, shown: parts.shown.map((p) => p.name + ": " + dueChipWords(p)), more: parts.more };
});
console.log(JSON.stringify(out));
`
	if err := os.WriteFile(script, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "--experimental-strip-types", "--no-warnings", script, in)
	cmd.Dir = web
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var lines []struct {
		Label string   `json:"label"`
		Shown []string `json:"shown"`
		More  int      `json:"more"`
	}
	if err := json.Unmarshal(out, &lines); err != nil {
		t.Fatalf("node output: %v\n%s", err, out)
	}
	if len(lines) != len(snaps) {
		t.Fatalf("%d answers read, %d came back", len(snaps), len(lines))
	}
	shownSteps, hiddenSteps := 0, 0
	for i, l := range lines {
		got := len(l.Shown) + l.More
		if got != snaps[i].WantDue {
			t.Fatalf("%s: the Overview line names %d projects, the server called %d Due: %+v", l.Label, got, snaps[i].WantDue, l)
		}
		if got > 0 {
			shownSteps++
			t.Logf("overview line  %-46s %s", l.Label, strings.Join(l.Shown, "; "))
		} else {
			hiddenSteps++
			t.Logf("overview line  %-46s (no line)", l.Label)
		}
	}
	if shownSteps == 0 || hiddenSteps == 0 {
		t.Fatalf("the steps never showed both a line and no line: %d with, %d without", shownSteps, hiddenSteps)
	}
}

// jsString is s as a JavaScript string literal (a file path in an import).
func jsString(s string) string {
	b, _ := json.Marshal("file://" + s)
	return string(b)
}
