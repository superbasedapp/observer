//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/gitview"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_assess_due.go is the "Due" reminder for repeat pen tests (security
// gap closure plan, lane A8, beta). The state is computed on every read: the
// project's last pen test that counts (the run record; secassesssvc.LastPentests) against the newest
// release tag reachable from HEAD (one read-only git command through the same
// seam as the boundary audit) and the days since the run. The decision is the
// pure rule table secassess.DecideDue; this file gathers the facts and serves
// three routes.
//
//	GET  /api/security/assessments/due               every project's state
//	GET  /api/security/assessments/due/plan?project= the last run's plan, ready
//	POST /api/security/assessments/due/reminder      {project, action}
//
// Nothing here starts a run. The plan route returns the earlier run's choices
// as data for the normal start form; a person presses Start there, and the
// launch route is the only way a run starts. The sub-agents choice is never
// carried over, and neither are lifted guardrails. The reminder route changes a
// note in a small node-local file (secassesssvc.DueStore) and nothing else; it
// is a row of the held-launch table, so a call from a process an agent started
// is held for a person, whose confirm an agent cannot give.

// securityAssessDueBetaWords is the one sentence that says what the beta has
// not been tested against. The web mark and docs/code-security.md say the same.
const securityAssessDueBetaWords = "The Due reminder has been tried against a throwaway git repository with made-up run dates, not yet against a long-lived project with many releases and years of pen tests."

// codeDueConfirmRequired is the code of the held answer: an agent asked for a
// change to the Due reminder and it waits for a person (the web table of fixes
// has a row for it, and the pin test reads it).
const codeDueConfirmRequired = dashapi.PendingCodeConfirmRequired

// The sizes and budgets of the release check.
const (
	securityAssessDueTagMax    = 256 << 10
	securityAssessDueBudget    = 10 * time.Second
	securityAssessDueBodyMax   = 4 << 10
	securityAssessDueNoCommits = "malformed object name"
)

// securityAssessDueSettingsJS is the three settings in force.
type securityAssessDueSettingsJS struct {
	AfterRelease bool `json:"after_release"`
	AfterDays    int  `json:"after_days"`
	WithoutRun   bool `json:"without_run"`
}

// securityAssessDueProjectJS is one project's Due state.
type securityAssessDueProjectJS struct {
	Hash     string `json:"hash"`
	Name     string `json:"name"`
	RootPath string `json:"root_path,omitempty"`
	OnDisk   bool   `json:"on_disk"`
	// Verdict is the rule table's answer.
	Verdict secassess.DueVerdict `json:"verdict"`
	// LastRunID and LastStartedAt are the project's last pen test that counts:
	// started, not a retest, and its result was checked and kept.
	LastRunID     string `json:"last_run_id,omitempty"`
	LastStartedAt string `json:"last_started_at,omitempty"`
	// NewerRunID and NewerStartedAt are a newer pen test whose result was not
	// kept (stopped early, still running, not checked or refused): the line
	// says so and counts from the last one that has a result.
	NewerRunID     string `json:"newer_run_id,omitempty"`
	NewerStartedAt string `json:"newer_started_at,omitempty"`
	// RemindUntil and Off are the stored note.
	RemindUntil string `json:"remind_until,omitempty"`
	Off         bool   `json:"off,omitempty"`
}

// securityAssessDueJS is the answer of GET .../due.
type securityAssessDueJS struct {
	ConfirmToken string                       `json:"confirm_token"`
	Beta         string                       `json:"beta"`
	Now          string                       `json:"now"`
	Settings     securityAssessDueSettingsJS  `json:"settings"`
	Projects     []securityAssessDueProjectJS `json:"projects"`
	// RemindDays is how long Remind me later hides the reminder.
	RemindDays int `json:"remind_days"`
	// NotesUnreadable says the file with the Remind me later and Turn off
	// choices could not be read; every reminder is then shown as if nothing was
	// chosen, and the choices cannot be changed until it is fixed.
	NotesUnreadable bool   `json:"notes_unreadable,omitempty"`
	NotesCode       string `json:"notes_code,omitempty"`
	NotesWords      string `json:"notes_words,omitempty"`
	NotesFile       string `json:"notes_file,omitempty"`
	// RunsUnreadable says the run history could not be read: no project's last
	// pen test is known, and nothing is shown as up to date.
	RunsUnreadable bool   `json:"runs_unreadable,omitempty"`
	RunsCode       string `json:"runs_code,omitempty"`
	RunsWords      string `json:"runs_words,omitempty"`
	RunsFile       string `json:"runs_file,omitempty"`
}

// securityAssessDueNow is the server's clock (tests pin it).
func (s *Server) securityAssessDueNow() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// securityAssessDueSettings reads the three settings from the effective config.
func (s *Server) securityAssessDueSettings() secassess.DueSettings {
	a := s.securityAssessConfig().Security.Assessments
	return secassess.DueSettings{AfterRelease: a.DueAfterRelease, AfterDays: a.DueAfterDays, WithoutRun: a.DueWithoutRun}
}

// securityAssessDueRelease reads the release check of one project folder: the
// tags reachable from HEAD, or the reason they could not be read. It runs one
// read-only git command; nothing is written.
func securityAssessDueRelease(ctx context.Context, root string) secassess.DueReleaseFacts {
	if !securityFixOnDisk(root) {
		return secassess.DueReleaseFacts{Code: secassess.DueFolderGone}
	}
	out, _, err := gitview.RunReadOnlyTimeout(ctx, root, securityAssessDueTagMax, securityAssessGitTimeout, secassess.DueTagArgs()...)
	if err != nil {
		switch {
		case errors.Is(err, gitview.ErrGitUnavailable):
			return secassess.DueReleaseFacts{Code: secassess.DueGitUnavailable}
		case errors.Is(err, gitview.ErrHostGitRefused):
			return secassess.DueReleaseFacts{Code: secassess.DueGitRefused}
		case gitview.IsNotRepoError(err):
			return secassess.DueReleaseFacts{Code: secassess.DueNotARepo}
		}
		// A repository with no commit yet has no HEAD to read tags from and
		// no tags: git says so with a fixed phrase.
		if f, ok := gitview.InspectError(err); ok && strings.Contains(f.Stderr, securityAssessDueNoCommits) && strings.Contains(f.Stderr, "HEAD") {
			return secassess.DueReleaseFacts{Read: true}
		}
		return secassess.DueReleaseFacts{Code: secassess.DueGitFailed}
	}
	tags, skipped := secassess.ParseDueTags(out)
	return secassess.DueReleaseFacts{Read: true, Tags: tags, Skipped: skipped}
}

// securityAssessDueProjects computes every project's Due state: each project
// with a started pen test run or a stored note, and, when due_without_run is on,
// each project folder on this machine. Projects are in name order.
func (s *Server) securityAssessDueProjects(ctx context.Context, now time.Time) securityAssessDueJS {
	out := securityAssessDueJS{Beta: securityAssessDueBetaWords, Now: now.Format(time.RFC3339), RemindDays: secassess.DueRemindDays, Projects: []securityAssessDueProjectJS{}}
	set := s.securityAssessDueSettings()
	out.Settings = securityAssessDueSettingsJS{AfterRelease: set.AfterRelease, AfterDays: set.AfterDays, WithoutRun: set.WithoutRun}

	runStore := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath))
	runs, runsErr := runStore.AllErr()
	notesStore := secassesssvc.SharedDue(secassesssvc.DuePath(s.opts.DBPath))
	notes, notesErr := notesStore.All()
	if notesErr != nil {
		out.NotesUnreadable, out.NotesCode, out.NotesFile = true, secassess.DueNoteUnreadable, secassesssvc.DuePath(s.opts.DBPath)
		out.NotesWords = "The file that holds your Remind me later and Turn off choices cannot be read, so every reminder is shown as if nothing was chosen, and the choices cannot be changed until it is fixed."
	}
	if runsErr != nil {
		out.RunsUnreadable, out.RunsCode, out.RunsFile = true, secassess.DueRunsUnreadable, secassesssvc.Path(s.opts.DBPath)
		out.RunsWords = secassess.DecideDue(secassess.DueFacts{Now: now, Settings: set, RunsUnreadable: true}).Words
	}

	var index map[string]store.SecProjectRef
	if s.db() != nil {
		index, _ = securityProjectIndex(ctx, store.New(s.db()))
	}
	names := map[string]string{}
	for _, r := range runs {
		if r.ProjectName != "" {
			names[r.ProjectRootHash] = r.ProjectName
		}
	}
	hashes := map[string]bool{}
	for _, h := range secassesssvc.ProjectsWithPentest(runs) {
		hashes[h] = true
	}
	for h := range notes {
		hashes[h] = true
	}
	if set.WithoutRun && runsErr == nil {
		for h, ref := range index {
			if securityFixOnDisk(ref.Root) {
				hashes[h] = true
			}
		}
	}
	ordered := make([]string, 0, len(hashes))
	for h := range hashes {
		ordered = append(ordered, h)
	}
	nameOf := func(h string) string {
		if ref, ok := index[h]; ok {
			return securityProjectName(ref)
		}
		if n := names[h]; n != "" {
			return n
		}
		return "a project that is no longer known"
	}
	sort.Slice(ordered, func(i, j int) bool {
		ni, nj := nameOf(ordered[i]), nameOf(ordered[j])
		if ni != nj {
			return ni < nj
		}
		return ordered[i] < ordered[j]
	})

	gitCtx, cancel := context.WithTimeout(ctx, securityAssessDueBudget)
	defer cancel()
	for _, h := range ordered {
		ref, known := index[h]
		p := securityAssessDueProjectJS{Hash: h, Name: nameOf(h)}
		if known {
			p.RootPath, p.OnDisk = ref.Root, securityFixOnDisk(ref.Root)
		}
		note := notes[h]
		f := secassess.DueFacts{Now: now, Settings: set, RunsUnreadable: runsErr != nil, RemindUntil: note.RemindUntil, TurnedOff: note.Off}
		if note.Off {
			p.Off = true
		}
		if note.RemindUntil.After(now) {
			p.RemindUntil = note.RemindUntil.UTC().Format(time.RFC3339)
		}
		last := secassesssvc.LastPentests(runs, h)
		if last.HasNewer && runsErr == nil {
			f.NewerStart = last.NewerAt
			p.NewerRunID, p.NewerStartedAt = last.Newer.ID, last.NewerAt.Format(time.RFC3339)
		}
		if last.Has && runsErr == nil {
			run, at := last.Run, last.At
			f.HasRun, f.RunID, f.LastStart = true, run.ID, at
			p.LastRunID, p.LastStartedAt = run.ID, at.Format(time.RFC3339)
			if set.AfterRelease {
				if gitCtx.Err() != nil {
					f.Release = secassess.DueReleaseFacts{Code: secassess.DueGitFailed}
				} else {
					f.Release = securityAssessDueRelease(gitCtx, p.RootPath)
				}
			}
		}
		p.Verdict = secassess.DecideDue(f)
		out.Projects = append(out.Projects, p)
	}
	return out
}

// handleSecurityAssessDue serves GET /api/security/assessments/due.
func (s *Server) handleSecurityAssessDue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	out := s.securityAssessDueProjects(r.Context(), s.securityAssessDueNow())
	out.ConfirmToken = setConfirmCookie(w, r)
	writeJSON(w, out)
}

// securityAssessDuePlanJS is the ready plan: the last pen test's choices as
// data for the normal start form. Nothing was started to produce it.
type securityAssessDuePlanJS struct {
	Project securityAssessProjectJS `json:"project"`
	Kind    string                  `json:"kind"`
	// HasPlan is false when the project has no pen test to repeat: the form
	// then opens with its usual choices.
	HasPlan   bool   `json:"has_plan"`
	LastRunID string `json:"last_run_id,omitempty"`
	// Target is the main address; TargetName its name (empty for a run of one
	// address). Start is its start choice and More the further addresses with
	// their names and start choices. Addresses lists every address, the main
	// one first.
	Target     string                  `json:"target,omitempty"`
	TargetName string                  `json:"target_name,omitempty"`
	Start      string                  `json:"start,omitempty"`
	Prepare    bool                    `json:"prepare,omitempty"`
	More       []securityAssessAddress `json:"more,omitempty"`
	Addresses  []securityAssessAddress `json:"addresses"`
	// SubAgents is always false: a run never inherits the choice. SubAgentsWas
	// says the last run had it on, and Notes carries the sentences beside the
	// plan about what was and was not carried over.
	SubAgents    bool     `json:"sub_agents"`
	SubAgentsWas bool     `json:"sub_agents_was,omitempty"`
	LiftsDropped int      `json:"lifts_dropped,omitempty"`
	Notes        []string `json:"notes"`
}

// securityAssessDuePlan builds the ready plan from the project's last started
// pen test. It reads the run record and nothing else.
func securityAssessDuePlan(run secassesssvc.Run) securityAssessDuePlanJS {
	c := securityAssessHeldChoices(run)
	out := securityAssessDuePlanJS{
		Kind: string(secassess.PentestLocal), HasPlan: true, LastRunID: run.ID,
		Target: run.Target, TargetName: c.TargetName, Start: c.Start, Prepare: c.Prepare, More: c.More,
		SubAgents: false, SubAgentsWas: run.SubAgents, LiftsDropped: len(run.Relax), Notes: []string{},
	}
	out.Addresses = []securityAssessAddress{{Name: c.TargetName, URL: run.Target, Start: c.Start}}
	out.Addresses = append(out.Addresses, c.More...)
	if run.SubAgents {
		out.Notes = append(out.Notes, "The agent's own sub-agents are off in this plan. The last pen test had them on, and a run never keeps that choice by itself, so tick it again if you want it.")
	}
	if len(run.Relax) > 0 {
		out.Notes = append(out.Notes, "Guardrails the last pen test lifted are not lifted in this plan. Each lift is asked for again, with who must agree to it.")
	}
	return out
}

// handleSecurityAssessDuePlan serves GET .../due/plan?project=<hash>.
func (s *Server) handleSecurityAssessDuePlan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	hash := r.URL.Query().Get("project")
	index, err := securityProjectIndex(ctx, store.New(s.db()))
	if err != nil {
		writeErrStatus(w, err, http.StatusInternalServerError)
		return
	}
	ref, known := index[hash]
	if !known {
		http.Error(w, "unknown project", http.StatusNotFound)
		return
	}
	runs, err := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)).AllErr()
	if err != nil {
		s.writeSecurityAssessRunErr(w, err)
		return
	}
	out := securityAssessDuePlanJS{Kind: string(secassess.PentestLocal), Addresses: []securityAssessAddress{}, Notes: []string{}}
	if run, ok := secassesssvc.LastPentests(runs, hash).PlanRun(); ok {
		out = securityAssessDuePlan(run)
	} else {
		out.Notes = append(out.Notes, "No pen test has been run on this project yet, so there is no earlier plan. The form opens with its usual choices.")
	}
	out.Project = securityAssessProjectJS{Hash: hash, Name: securityProjectName(ref), RootPath: ref.Root, OnDisk: securityFixOnDisk(ref.Root)}
	writeJSON(w, out)
}

// securityAssessDueBody is the body of POST .../due/reminder.
type securityAssessDueBody struct {
	Project string `json:"project"`
	Action  string `json:"action"`
}

// dueSetReminder writes the project's note: the one entry point that changes
// the Remind me later and Turn off choices. It is a launch sink of the hold
// table's pin (launchSinkFuncs) because the route that reaches it is held for a
// person when an agent asks.
func dueSetReminder(d *secassesssvc.DueStore, project, action string, now time.Time) (secassess.DueNote, error) {
	return d.Apply(project, action, now)
}

// securityAssessDueResultJS is the answer of the reminder route.
type securityAssessDueResultJS struct {
	OK          bool   `json:"ok"`
	Project     string `json:"project"`
	Action      string `json:"action"`
	RemindUntil string `json:"remind_until,omitempty"`
	Off         bool   `json:"off"`
}

// handleSecurityAssessDueReminder serves POST .../due/reminder. A person's own
// click in the dashboard is answered here; a call from a process an agent
// started is held before it gets here (agentLaunchRoutes).
func (s *Server) handleSecurityAssessDueReminder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireJSONConfirm(w, r) {
		return
	}
	var body securityAssessDueBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securityAssessDueBodyMax)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !securityAssessDueActionKnown(body.Action) {
		http.Error(w, "unknown action: use later, off, show or on", http.StatusBadRequest)
		return
	}
	notes := secassesssvc.SharedDue(secassesssvc.DuePath(s.opts.DBPath))
	cur, err := notes.Get(body.Project)
	if err != nil {
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "The file that holds your Remind me later and Turn off choices cannot be read, so nothing was changed.", "code": secassess.DueNoteUnreadable})
		return
	}
	// A project the node does not know can only have a stored note undone.
	known := false
	if s.db() != nil {
		if index, err := securityProjectIndex(r.Context(), store.New(s.db())); err == nil {
			_, known = index[body.Project]
		}
	}
	if !known && cur.Empty() {
		http.Error(w, "unknown project", http.StatusNotFound)
		return
	}
	next, err := dueSetReminder(notes, body.Project, body.Action, s.securityAssessDueNow())
	switch {
	case errors.Is(err, secassesssvc.ErrDueUnreadable):
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "The file that holds your Remind me later and Turn off choices cannot be read, so nothing was changed.", "code": secassess.DueNoteUnreadable})
		return
	case err != nil:
		writeErrStatus(w, err, http.StatusInternalServerError)
		return
	}
	res := securityAssessDueResultJS{OK: true, Project: body.Project, Action: body.Action, Off: next.Off}
	if !next.RemindUntil.IsZero() {
		res.RemindUntil = next.RemindUntil.UTC().Format(time.RFC3339)
	}
	writeJSON(w, res)
}

// securityAssessDueActionKnown reports an action the note table has.
func securityAssessDueActionKnown(action string) bool {
	for _, a := range secassess.DueActions() {
		if a == action {
			return true
		}
	}
	return false
}

// securityAssessDueHeld is the hold card of the reminder route: what an agent
// asked for, in plain words, with the fact that it starts nothing.
func (s *Server) securityAssessDueHeld(r *http.Request, body []byte) heldExtra {
	refuse := func(status int, msg string) heldExtra {
		return heldExtra{Refuse: func(w http.ResponseWriter) { http.Error(w, msg, status) }}
	}
	if len(body) > securityAssessDueBodyMax {
		return refuse(http.StatusBadRequest, "invalid JSON body: request body too large")
	}
	var b securityAssessDueBody
	if err := json.Unmarshal(body, &b); err != nil {
		return refuse(http.StatusBadRequest, "invalid JSON body: "+err.Error())
	}
	if !securityAssessDueActionKnown(b.Action) {
		return refuse(http.StatusBadRequest, "unknown action: use later, off, show or on")
	}
	name := "an unknown project"
	if s.db() != nil {
		if index, err := securityProjectIndex(r.Context(), store.New(s.db())); err == nil {
			if ref, ok := index[b.Project]; ok {
				name = securityProjectName(ref)
			}
		}
	}
	words := map[string]string{
		secassess.DueActionLater: "Hide the Due reminder for this project for 7 days.",
		secassess.DueActionOff:   "Turn the Due reminder off for this project. It stays off until it is turned on again from the Settings page or the Assessments tab of Code security.",
		secassess.DueActionShow:  "Show the Due reminder for this project again now.",
		secassess.DueActionOn:    "Turn the Due reminder on again for this project.",
	}[b.Action]
	rows := []dashapi.PendingLaunchDetail{
		{Label: "What it changes", Value: words},
		{Label: "Project", Value: name},
		{Label: "Starts nothing", Value: "No pen test starts and no agent runs. It changes only a note on this machine that says whether to remind you."},
	}
	return heldExtra{Card: &heldCard{What: "Change the Due reminder for a project (starts nothing)", Details: rows}}
}
