//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/scrub"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_assess_box.go is the box assessment's part of the Security assessments
// routes (lane P4-BOXASSESS). The kind is Observer-run like the LLM red team: no
// agent, no terminal. It adds NO route; every route dispatches on the kind's flag
// (secassess.Kind.Box(), or the run's box record) at one line in the existing
// handler:
//
//	GET  .../plan         the plan block "box" (the sandbox rows and what each can
//	                      do, the steps, the upload's size and scope key, the
//	                      consent words, the settings in force)
//	POST .../launch       the launch body's "box" member starts the job, after the
//	                      person's consent and the plan's scope key
//	POST .../stop         cancels the job (the box is deleted on the way out)
//	POST .../delete-data  removes the side data and the run folder's result files
//
// The launch route stays the held, asked route (agentLaunchRoutes, R-168): an
// agent cannot start a run, and the card a held launch is parked with says what
// would leave the machine and to whom. This file does no I/O of its own beyond the
// run record and the project's run folder: the box, the upload and the scanners
// are behind the dashapi.Box seam, and no sandbox provider is named here (a row is
// an id and a label the person is shown).

// The refusal codes this file adds (the rules' own codes come from
// secassess.BoxEligible).
const (
	codeBoxUnavailable = "box_unavailable"
	codeBoxBadRequest  = "box_bad_request"
)

// boxSeam returns the seam, nil when this dashboard has none.
func (s *Server) boxSeam() *dashapi.Box {
	b := s.opts.Box
	if b == nil || b.Facts == nil || b.Run == nil {
		return nil
	}
	return b
}

// boxUnavailableWords is the sentence of a dashboard that has no seam.
const boxUnavailableWords = "This dashboard cannot run a box assessment: the box runner is not part of this process. Open the dashboard the Observer daemon serves."

// boxRequestFromQuery reads the plan's query: steps (repeat or comma-separate),
// subdir and sandbox, and what the steps that run code, name a repository or ask a
// model need (the test command, the app's start command, port and first path, the
// repository and its commit, the review model, and the person's choice to leave the
// extra hosts out). The ticks that consent to those are read here too, so the plan
// can say what a launch would be refused for; only the launch's body is ever acted
// on.
func boxRequestFromQuery(q url.Values) secassess.BoxRequest {
	flag := func(k string) bool {
		switch strings.ToLower(strings.TrimSpace(q.Get(k))) {
		case "1", "true", "on", "yes":
			return true
		}
		return false
	}
	port, _ := strconv.Atoi(strings.TrimSpace(q.Get("app_port")))
	req := secassess.BoxRequest{
		Subdir: strings.TrimSpace(q.Get("subdir")), Sandbox: strings.TrimSpace(q.Get("sandbox")),
		TestCommand: strings.TrimSpace(q.Get("test_command")), AppStart: strings.TrimSpace(q.Get("app_start")), AppPort: port,
		AppPath: strings.TrimSpace(q.Get("app_path")), RunConfirm: flag("run_confirm"), DASTAccept: flag("dast_accept"),
		RepoURL: strings.TrimSpace(q.Get("repo_url")), Commit: strings.TrimSpace(q.Get("commit")),
		ReviewModel: strings.TrimSpace(q.Get("review_model")), ReviewConfirm: flag("review_confirm"), NoExtraHosts: flag("no_extra_hosts"),
	}
	for _, v := range q["steps"] {
		for _, st := range strings.Split(v, ",") {
			if st = strings.TrimSpace(st); st != "" {
				req.Steps = append(req.Steps, st)
			}
		}
	}
	return req
}

// boxWithDefaults gives a request that names no steps the steps the setting says.
func boxWithDefaults(req secassess.BoxRequest, a config.SecurityAssessmentsConfig) secassess.BoxRequest {
	if len(req.Steps) == 0 {
		req.Steps = append([]string(nil), a.BoxSteps...)
	}
	// A request that names a review model has the review step: the model is what the
	// person chose, and a step list that left the review out would drop it silently.
	if strings.TrimSpace(req.ReviewModel) != "" && !slices.Contains(req.Steps, string(secassess.BoxReview)) {
		req.Steps = append(slices.Clone(req.Steps), string(secassess.BoxReview))
	}
	return req
}

// boxQueryOf is what a plan asks the machine about. A request the rules will
// refuse for its steps or its folder is read as the plain defaults so the facts
// still come back (the gate then refuses in its own words).
func boxQueryOf(root string, req secassess.BoxRequest) dashapi.BoxQuery {
	n, bad := secassess.BoxNormalize(req)
	if bad != "" {
		n = secassess.BoxRequest{Steps: secassess.BoxDefaultSteps()}
	}
	return dashapi.BoxQuery{Root: root, Subdir: n.Subdir, Steps: n.Steps, RepoURL: n.RepoURL, Commit: n.Commit}
}

// boxFactsOf turns the seam's plain facts into the pure core's. extraHostsOff is the
// setting box_extra_hosts read as it is on disk now (a change in Settings holds for
// the next plan without a restart).
func boxFactsOf(root string, f dashapi.BoxFacts, running, extraHostsOff bool) secassess.BoxFacts {
	out := secassess.BoxFacts{
		ProjectOnDisk: securityFixOnDisk(root), RunInProgress: running, Engines: map[secassess.BoxStep]secassess.BoxEngineFact{},
		ManifestCount: f.ManifestCount, ManifestBytes: f.ManifestBytes, ManifestExcl: f.ManifestExcluded, ManifestRefused: f.ManifestRefused,
		ScopeKey: f.ScopeKey, MinIsoRank: f.MinIsoRank, RemoteCloneAllowed: f.RemoteCloneAllowed, RepoHostListed: f.RepoHostListed,
		ExtraHostsOff: extraHostsOff, GoModules: f.GoModules,
	}
	for _, r := range f.Rows {
		out.Rows = append(out.Rows, secassess.BoxRowFacts{
			ID: r.ID, Label: r.Label, Remote: r.Remote, Exec: r.Exec, Upload: r.Upload, NetNone: r.NetNone,
			NetReadBack: r.NetReadBack, IsoReadBack: r.IsoReadBack, Connected: r.Connected,
			Enabled: r.Enabled, NotBuilt: r.NotBuilt, IsoFixed: r.IsoFixed, IsoRank: r.IsoRank, IsoName: r.IsoClass,
			AskIsoRank: f.MinIsoRank, AskIsoName: f.MinIsoClass,
			MemoryMiB: r.MemoryMiB, Minutes: r.Minutes, LimitRefused: r.LimitRefused,
			DailyMinutes: r.DailyMinutes, UsedMinutes: r.UsedMinutes, Setup: boxSetupFactsOf(r.Setup),
		})
	}
	for id, e := range f.Engines {
		out.Engines[secassess.BoxStep(id)] = secassess.BoxEngineFact{Available: e.Available, Code: e.Code, Reason: e.Reason}
	}
	return out
}

// boxProfileFactOf is the pure core's reading of one saved profile.
func boxProfileFactOf(p dashapi.BoxProfile) secassess.BoxProfileFact {
	return secassess.BoxProfileFact{Exists: p.Exists, MemoryMiB: p.MemoryMiB, Network: p.Network, Hosts: slices.Clone(p.Hosts), Secrets: p.Secrets}
}

// boxSetupFactsOf turns a row's saved-profile facts into the pure core's.
func boxSetupFactsOf(s dashapi.BoxSetup) secassess.BoxSetupFacts {
	out := secassess.BoxSetupFacts{
		Offered: s.Offered, ReadErr: s.ReadErr, ReviewErr: s.ReviewErr, Run: boxProfileFactOf(s.Run), Fetch: boxProfileFactOf(s.Fetch),
		PlaceholderPrefix: s.PlaceholderPrefix,
	}
	if len(s.Review) > 0 {
		out.Review = make(map[string]secassess.BoxReviewFact, len(s.Review))
	}
	for id, rf := range s.Review {
		out.Review[id] = secassess.BoxReviewFact{
			SecretExists: rf.SecretExists, SecretBound: rf.SecretBound, SecretHosts: slices.Clone(rf.SecretHosts),
			Profile: boxProfileFactOf(rf.Profile), Linked: slices.Clone(rf.Linked),
		}
	}
	return out
}

// boxLiveDeps are the dependencies that answer "is a run going on this node": the
// run record and the node's one registry of Observer-run jobs, with the platform's
// process start token, so a run another process owns (the daemon, or a standalone
// dashboard) counts. The slot is shared with the LLM red team.
func (s *Server) boxLiveDeps() secassesssvc.BoxDeps {
	d := secassesssvc.BoxDeps{Runs: secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)), Runners: s.llmrtRunners()}
	if seam := s.opts.Box; seam != nil {
		d.StartToken = seam.StartToken
	}
	return d
}

// securityAssessBoxFacts reads the machine's facts through the seam for one
// request, with whether a job is going now.
func (s *Server) securityAssessBoxFacts(ctx context.Context, root string, req secassess.BoxRequest) (secassess.BoxFacts, dashapi.BoxFacts, bool) {
	seam := s.boxSeam()
	if seam == nil {
		return secassess.BoxFacts{}, dashapi.BoxFacts{}, false
	}
	raw := seam.Facts(ctx, boxQueryOf(root, req))
	_, running := s.boxLiveDeps().LiveRun()
	return boxFactsOf(root, raw, running, !s.securityAssessConfig().Security.Assessments.BoxExtraHosts), raw, true
}

// securityAssessBoxDisabled says why the kind cannot be planned now, "" when it
// can: this dashboard has no runner, the switch is off, or no sandbox row can run
// it, with the refusal's closed code. The card shows the sentence beside the kind, and links the code to its fix. It reads the rows only, never a
// file of a project.
func (s *Server) securityAssessBoxDisabled(ctx context.Context) (code, words string) {
	seam := s.boxSeam()
	if seam == nil {
		return codeBoxUnavailable, boxUnavailableWords
	}
	if !s.securityAssessConfig().Security.Assessments.BoxEnabled {
		return secassess.BoxRefusalOff, secassess.BoxOffWords()
	}
	f := boxFactsOf("", seam.Facts(ctx, dashapi.BoxQuery{}), false, false)
	for _, r := range f.Rows {
		if ok, _, _ := secassess.BoxEligibleRow(r); ok {
			return "", ""
		}
	}
	_, g := secassess.BoxPickRow(f.Rows, "")
	return g.Code, g.Reason
}

// ---- the plan ----

type securityAssessBoxStepJS struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// Engine names the program that does the work ("" for Observer's own code) and
	// Where says where it runs: "scan_box" or "daemon".
	Engine string `json:"engine,omitempty"`
	Where  string `json:"where"`
	// Trust says what the step's result is worth: "scan" (trusted tools read
	// untrusted data), "observed" (the project's code ran) or "model" (a model's
	// opinion).
	Trust string `json:"trust"`
	Words string `json:"words"`
	// Selected says the plan has the step; Runs says it will run; Reason is why a
	// selected step will not (its program is not on this machine).
	Selected bool   `json:"selected"`
	Runs     bool   `json:"runs"`
	Reason   string `json:"reason,omitempty"`
	// Install names the guided install that would put the step's program on this
	// machine ("opengrep", "trivy", "osv-scanner", "nuclei"), when one applies; the
	// dialog offers it beside the reason.
	Install string `json:"install,omitempty"`
}

type securityAssessBoxRowJS struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	// Eligible says the row can run the kind; Code and Reason are why not.
	Eligible  bool   `json:"eligible"`
	Code      string `json:"code,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Connected bool   `json:"connected"`
	Minutes   int    `json:"minutes,omitempty"`
	Chosen    bool   `json:"chosen"`
}

type securityAssessBoxUploadJS struct {
	Files    int    `json:"files"`
	Bytes    int64  `json:"bytes"`
	Excluded int    `json:"excluded"`
	Refused  string `json:"refused,omitempty"`
}

type securityAssessBoxSettingsJS struct {
	MinIsolation string   `json:"min_isolation"`
	Steps        []string `json:"steps"`
	ScanMinutes  int      `json:"scan_minutes"`
}

// securityAssessBoxPlanJS is the plan's "box" block.
type securityAssessBoxPlanJS struct {
	// Enabled is box_enabled; Available says this dashboard has the runner a run
	// needs (a build or a process without it cannot run one).
	Enabled   bool                      `json:"enabled"`
	Available bool                      `json:"available"`
	Steps     []securityAssessBoxStepJS `json:"steps"`
	Rows      []securityAssessBoxRowJS  `json:"rows"`
	// Request echoes what the plan was asked about (the consent and the scope key
	// travel only in the launch body).
	Request secassess.BoxRequest `json:"request"`
	// Provider is the label of the sandbox row the run would use: the party the
	// project copy goes to ("" until the rules chose a row).
	Provider string `json:"provider,omitempty"`
	// Upload is the size of the copy and Scope the key the launch must send back; the
	// run refuses to copy a different scope.
	Upload securityAssessBoxUploadJS `json:"upload"`
	Scope  string                    `json:"scope,omitempty"`
	// Minutes is the box lifetime after the box-minute limits, summed over every box
	// the run makes, with today's limit and use on the chosen row.
	Minutes      int `json:"minutes,omitempty"`
	DailyMinutes int `json:"daily_minutes,omitempty"`
	UsedMinutes  int `json:"used_minutes,omitempty"`
	// ScanBox, RunBox, FetchBox and ReviewBox say which boxes the run makes (a plan
	// the rules refuse makes none).
	ScanBox   bool `json:"scan_box"`
	RunBox    bool `json:"run_box"`
	FetchBox  bool `json:"fetch_box"`
	ReviewBox bool `json:"review_box"`
	// Run and Fetch are the two saved profiles a run box and a fetch box are made
	// from, as the chosen row reports them (read only when a step needs one).
	// CanOfferProfiles says one is missing, or lacks an extra host, and the row can
	// make it (that is a person's action).
	Run              securityAssessBoxProfileJS `json:"run"`
	Fetch            securityAssessBoxProfileJS `json:"fetch"`
	CanOfferProfiles bool                       `json:"can_offer_profiles"`
	// Review is the model review's block (always present, so the dialog can offer
	// the choice); ExtraHosts says which hosts beyond the strict lists this run's
	// boxes may reach, and why, or that they are off.
	Review     securityAssessBoxReviewJS `json:"review"`
	ExtraHosts secassess.BoxHostsGate    `json:"extra_hosts"`
	// RemoteCloneAllowed says the settings let a box clone a repository.
	RemoteCloneAllowed bool `json:"remote_clone_allowed"`
	// App is the app scan's start command and port guessed from the project's own
	// files, which the dialog offers as editable defaults (absent when none was
	// found).
	App *dashapi.BoxAppSuggestion `json:"app,omitempty"`
	// Consent are the sentences the person ticks (present only for a plan the rules
	// accept).
	Consent  []string                    `json:"consent"`
	Settings securityAssessBoxSettingsJS `json:"settings"`
	// Limits are the honest limits of what a box run measures; StopWords the closed
	// sentences of the ways a run ends.
	Limits    []string `json:"limits"`
	StopWords []string `json:"stop_words"`
}

// securityAssessBoxPlan answers the plan of the box kind: the verdict of the rules
// B1 to B8 with its sentence, and everything the dialog shows. It writes the
// response itself.
func (s *Server) securityAssessBoxPlan(w http.ResponseWriter, r *http.Request, out *securityAssessPlanJS, root string) {
	ctx := r.Context()
	a := s.securityAssessConfig().Security.Assessments
	req := boxWithDefaults(boxRequestFromQuery(r.URL.Query()), a)
	block := &securityAssessBoxPlanJS{
		Enabled: a.BoxEnabled, Steps: []securityAssessBoxStepJS{}, Rows: []securityAssessBoxRowJS{}, Request: req, Consent: []string{},
		Settings: securityAssessBoxSettingsJS{MinIsolation: a.BoxMinIsolation, Steps: append([]string{}, a.BoxSteps...), ScanMinutes: a.BoxScanMinutes},
		Limits:   boxLimitsOf(req.Steps), StopWords: boxStopWordsList(),
		Review:     securityAssessBoxReviewJS{Providers: []securityAssessBoxProviderJS{}, Limits: append([]string{}, secassess.BoxReviewLimits...)},
		ExtraHosts: secassess.BoxHostsGate{On: !req.NoExtraHosts && a.BoxExtraHosts, OffBySetting: !a.BoxExtraHosts, Allowed: []secassess.BoxExtraHost{}},
	}
	out.Box = block
	for _, st := range secassess.BoxSteps() {
		block.Steps = append(block.Steps, securityAssessBoxStepJS{
			ID: string(st.ID), Title: st.Title, Engine: st.Engine, Where: string(st.Where), Trust: string(st.Trust), Words: st.Words,
			Selected: slices.Contains(req.Steps, string(st.ID)),
		})
	}
	if s.boxSeam() == nil {
		out.OK, out.Code, out.Reason = false, codeBoxUnavailable, boxUnavailableWords
		writeJSON(w, out)
		return
	}
	block.Available = true
	// The switch is read before the machine is: with the box assessment off, nothing
	// reads the sandbox rows, their saved profiles or keys, or the project's folder.
	if !a.BoxEnabled {
		out.OK, out.Rule, out.Code, out.Reason = false, "B0", secassess.BoxRefusalOff, secassess.BoxOffWords()
		writeJSON(w, out)
		return
	}
	facts, raw, ok := s.securityAssessBoxFacts(ctx, root, req)
	if !ok {
		out.OK, out.Code, out.Reason = false, codeBoxUnavailable, boxUnavailableWords
		writeJSON(w, out)
		return
	}
	gate := secassess.BoxEligible(facts, req, false)
	out.OK, out.Rule, out.Code, out.Reason = gate.OK, gate.Rule, gate.Code, gate.Reason
	block.Request = gate.Request
	if len(block.Request.Steps) == 0 {
		block.Request.Steps = req.Steps
	}
	block.Limits = boxLimitsOf(block.Request.Steps)
	block.Upload = securityAssessBoxUploadJS{Files: raw.ManifestCount, Bytes: raw.ManifestBytes, Excluded: raw.ManifestExcluded, Refused: raw.ManifestRefused}
	block.Scope = raw.ScopeKey
	block.RemoteCloneAllowed = raw.RemoteCloneAllowed
	if raw.App.Start != "" || raw.App.Port != 0 {
		app := raw.App
		block.App = &app
	}
	block.Provider = gate.Row.Label
	block.Minutes = gate.Minutes
	block.DailyMinutes, block.UsedMinutes = gate.Row.DailyMinutes, gate.Row.UsedMinutes
	block.ScanBox, block.RunBox, block.FetchBox, block.ReviewBox = gate.Box, gate.RunBox, gate.FetchBox, gate.ReviewBox
	// The row's saved profiles are read only for a plan whose steps need a box made
	// from one; for any other plan they are unread, which the plan says so as not to
	// read as missing.
	setup := gate.Row.Setup
	known := gate.Row.ID != "" && secassess.BoxNeedsSetup(block.Request.Steps, block.Request.RepoURL) && setup.Offered && setup.ReadErr == ""
	block.Run, block.Fetch = boxProfileView(secassess.BoxProfileRun, setup.Run, known), boxProfileView(secassess.BoxProfileFetch, setup.Fetch, known)
	block.Review = s.boxReviewBlock(block.Request, setup, known, raw.ManifestBytes, s.boxShowUSD(ctx))
	block.CanOfferProfiles = boxCanOfferProfiles(s.boxSeam(), setup, known, facts.ExtraHostsOff)
	if gate.Hosts.Allowed != nil || gate.OK {
		block.ExtraHosts = gate.Hosts
	}
	for _, row := range facts.Rows {
		ok, code, why := secassess.BoxEligibleRow(row)
		block.Rows = append(block.Rows, securityAssessBoxRowJS{
			ID: row.ID, Label: row.Label, Eligible: ok, Code: code, Reason: why, Connected: row.Connected, Minutes: row.Minutes,
			Chosen: gate.Row.ID != "" && gate.Row.ID == row.ID,
		})
	}
	for i := range block.Steps {
		st := &block.Steps[i]
		st.Runs = slices.Contains(gate.Run, secassess.BoxStep(st.ID))
		for _, sk := range gate.Skipped {
			if string(sk.Step) == st.ID {
				st.Reason = sk.Reason
			}
		}
		if e, known := facts.Engines[secassess.BoxStep(st.ID)]; st.Engine != "" && st.Reason == "" && (!known || !e.Available) {
			st.Reason = e.Reason
		}
		if e, known := raw.Engines[st.ID]; known && !e.Available && st.Selected && !st.Runs {
			st.Install = e.Install
		}
	}
	if gate.OK {
		block.Consent = secassess.BoxConsentLines(gate, facts, out.Project.Name)
	}
	writeJSON(w, out)
}

// boxStopWordsList is the closed stop sentences in order.
func boxStopWordsList() []string {
	out := []string{}
	for _, why := range []string{"", secassess.StopCancelled, secassess.StopDaemonStopped, secassess.BoxStopBoxFailed, secassess.BoxStopPostureRefused} {
		out = append(out, secassess.BoxStopWords(why))
	}
	return out
}

// ---- the launch ----

// boxLaunchCheck is what a launch has worked out before anything starts: the
// project, this machine's facts and the verdict of the rules.
type boxLaunchCheck struct {
	ref   store.SecProjectRef
	facts secassess.BoxFacts
	gate  secassess.BoxGate
}

// securityAssessBoxLaunch starts one run: the rules B1 to B10 (the person's consent
// and the scope key the plan showed among them), a record, the run folder, then
// the job on its own goroutine. No terminal is opened and no approval is created.
// A managed node's launch and end write the module's content-free audit rows.
func (s *Server) securityAssessBoxLaunch(w http.ResponseWriter, r *http.Request, k secassess.Kind, body securityAssessLaunchRequest) {
	ctx := r.Context()
	chk, refuse := s.securityAssessBoxCheck(ctx, body)
	if refuse != nil {
		refuse(w)
		return
	}
	ref, facts, gate := chk.ref, chk.facts, chk.gate
	relax := s.securityAssessRelaxFacts(ctx, k.ID, ref.Root, SandboxAvailability{})
	reported, _ := secassess.ReportRoute(secassess.ReportInput{Tenancy: relax.Tenancy, ReportToOrg: relax.Policy.ReportToOrg})
	cfg := s.securityAssessConfig()
	run, err := secassesssvc.StartBox(s.boxJobContext(), secassesssvc.BoxLaunch{
		RunID: body.RunID, ProjectRoot: ref.Root, ProjectRootHash: body.ProjectRootHash, ProjectName: securityProjectName(ref),
		Request: gate.Request, Steps: gate.Run, Skipped: gate.Skipped, Row: gate.Row.ID, Provider: gate.Row.Label, Minutes: gate.Minutes,
		ShowUSD: s.boxShowUSD(ctx), Extra: boxExecExtraOf(gate),
		Reported: reported, Tenancy: string(relax.Tenancy), Now: time.Now(),
	}, s.boxDeps(cfg, reported, gate, facts))
	switch {
	case err == nil:
	case isRunnerBusy(err):
		writeSecurityAssessRefusal(w, http.StatusConflict, "B4", secassess.BoxRefusalRunInProgress, "Another run started by Observer is still going on this node. Wait for it to end, or stop it, then start another.")
		return
	default:
		if s.writeSecurityAssessRecordErr(w, err) {
			return
		}
		writeErrStatus(w, err, http.StatusInternalServerError)
		return
	}
	s.securityAssessAudit(ctx, reported, "launch", body.ProjectRootHash, "", securityAssessBoxLaunchDetail(run, cfg.Security.Assessments))
	writeJSON(w, map[string]any{"run_id": run.ID, "run": s.securityAssessRunViewFull(ctx, run, ref.Root)})
}

// securityAssessBoxCheck runs the launch's checks, in the order the launch has
// always made them: the run id, the box member, a run already recorded, the
// project, this dashboard's runner, the switch, this machine's facts, the rules B1
// to B10 and last whether the run history can take a new run. It writes nothing. A
// refusal comes back as the function that answers it, so the launch and the hold
// of an agent's launch answer a refused launch the same way and cannot drift
// apart.
func (s *Server) securityAssessBoxCheck(ctx context.Context, body securityAssessLaunchRequest) (boxLaunchCheck, func(w http.ResponseWriter)) {
	refused := func(f func(w http.ResponseWriter)) (boxLaunchCheck, func(w http.ResponseWriter)) {
		return boxLaunchCheck{}, f
	}
	if !secassess.ValidRunID(body.RunID) {
		return refused(func(w http.ResponseWriter) { http.Error(w, "bad run id: read the plan again", http.StatusBadRequest) })
	}
	if body.Box == nil {
		return refused(func(w http.ResponseWriter) {
			writeSecurityAssessRefusal(w, http.StatusBadRequest, "", codeBoxBadRequest, "The launch names no box request: read the plan again and confirm it.")
		})
	}
	runs := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath))
	if _, recorded := runs.Get(body.RunID); recorded {
		return refused(func(w http.ResponseWriter) {
			http.Error(w, "that run was already started: read the plan again", http.StatusConflict)
		})
	}
	index, err := securityProjectIndex(ctx, store.New(s.db()))
	if err != nil {
		return refused(func(w http.ResponseWriter) { writeErrStatus(w, err, http.StatusInternalServerError) })
	}
	ref, known := index[body.ProjectRootHash]
	if !known {
		return refused(func(w http.ResponseWriter) { http.Error(w, "unknown project", http.StatusNotFound) })
	}
	a := s.securityAssessConfig().Security.Assessments
	req := boxWithDefaults(*body.Box, a)
	unavailable := func() (boxLaunchCheck, func(http.ResponseWriter)) {
		return refused(func(w http.ResponseWriter) {
			writeSecurityAssessRefusal(w, http.StatusServiceUnavailable, "", codeBoxUnavailable, boxUnavailableWords)
		})
	}
	if s.boxSeam() == nil {
		return unavailable()
	}
	// The switch is read before the machine is (see securityAssessBoxPlan).
	if !a.BoxEnabled {
		return refused(func(w http.ResponseWriter) {
			writeSecurityAssessRefusal(w, http.StatusConflict, "B0", secassess.BoxRefusalOff, secassess.BoxOffWords())
		})
	}
	facts, _, ok := s.securityAssessBoxFacts(ctx, ref.Root, req)
	if !ok {
		return unavailable()
	}
	gate := secassess.BoxEligible(facts, req, true)
	if !gate.OK {
		return refused(func(w http.ResponseWriter) {
			writeSecurityAssessRefusal(w, http.StatusConflict, gate.Rule, gate.Code, gate.Reason)
		})
	}
	// A record error with its own 409 refuses the launch; any other error does not
	// (the launch has never stopped for one).
	if err := runs.CanRecord(); err != nil {
		if _, _, known := securityAssessRecordErrWords(err); known {
			return refused(func(w http.ResponseWriter) { s.writeSecurityAssessRecordErr(w, err) })
		}
	}
	return boxLaunchCheck{ref: ref, facts: facts, gate: gate}, nil
}

// securityAssessBoxHeld is the hold's card for a box launch: built from the same
// checks the launch makes, so an agent's launch is parked with the words the person
// would have ticked (what leaves, to whom, what is read back, when the box is
// deleted), and a launch the rules would refuse is refused here, in the launch's
// own words, and held for nothing.
func (s *Server) securityAssessBoxHeld(r *http.Request, b securityAssessLaunchRequest) heldExtra {
	chk, refuse := s.securityAssessBoxCheck(r.Context(), b)
	if refuse != nil {
		return heldExtra{Refuse: refuse}
	}
	card := secassess.BoxHeldCard(secassess.BoxHeldInput{Gate: chk.gate, Facts: chk.facts, Project: securityProjectName(chk.ref)})
	rows := make([]dashapi.PendingLaunchDetail, 0, len(card.Rows))
	for _, row := range card.Rows {
		rows = append(rows, dashapi.PendingLaunchDetail{Label: row.Label, Value: row.Value, Warn: row.Check})
	}
	return heldExtra{Card: &heldCard{What: card.What, Details: rows}}
}

// boxJobContext is the context a job runs under: the daemon's, so that a daemon
// stop ends it (the dashboard server's own request context must not).
func (s *Server) boxJobContext() context.Context {
	if seam := s.boxSeam(); seam != nil && seam.Ctx != nil {
		return seam.Ctx
	}
	return context.Background()
}

// boxDeps is the job's ports: the run record, the registry, the executor (the
// seam, converted, with the choices this launch was confirmed with), the redactor
// every box text goes through, and the content-free audit row at the end.
func (s *Server) boxDeps(cfg config.Config, reported bool, gate secassess.BoxGate, facts secassess.BoxFacts) secassesssvc.BoxDeps {
	seam := s.boxSeam()
	execute := func(ctx context.Context, in secassesssvc.BoxExecIn, h secassesssvc.BoxHooks) secassesssvc.BoxExecOut {
		steps := make([]string, 0, len(in.Steps))
		for _, st := range in.Steps {
			steps = append(steps, string(st))
		}
		rq, x := in.Request, in.Extra
		out := seam.Run(ctx, dashapi.BoxRunIn{
			RunID: in.RunID, ProjectRoot: in.ProjectRoot, Subdir: rq.Subdir, Row: gate.Row.ID, Steps: steps,
			// Minutes is the scan box's own lifetime: the run, fetch and review boxes have their
			// own, and gate.Minutes is the sum the plan showed.
			Minutes:    gate.Row.Minutes,
			MinIsoRank: facts.MinIsoRank, ScopeKey: facts.ScopeKey, Nonce: in.Nonce,
			TestCommand: rq.TestCommand, AppStart: rq.AppStart, AppPort: rq.AppPort, AppPath: rq.AppPath, RepoURL: rq.RepoURL, Commit: rq.Commit,
			ReviewModel: rq.ReviewModel, ReviewProfile: x.ReviewProfile, NoExtraHosts: rq.NoExtraHosts || facts.ExtraHostsOff,
			RunHosts: x.RunHosts, FetchHosts: x.FetchHosts, ReviewHosts: x.ReviewHosts, PlaceholderPrefix: x.PlaceholderPrefix,
		}, dashapi.BoxRunHooks{
			Start:   func(step string) { h.Start(secassess.BoxStep(step)) },
			Done:    func(raw dashapi.BoxStepRaw) { h.Done(boxStepRawPriced(raw, s.boxReviewCost)) },
			Upload:  h.Upload,
			Posture: func(p dashapi.BoxPosture) { h.Posture(boxPostureOf(p)) },
			Unscanned: func(u dashapi.BoxUnscanned) {
				h.Unscanned(boxUnscannedOf(u))
			},
		})
		res := secassesssvc.BoxExecOut{StopWhy: out.StopWhy, BoxesGone: out.BoxesGone, BoxLeftover: out.BoxLeftover, RefRoot: out.RefRoot}
		if out.Posture != nil {
			p := boxPostureOf(*out.Posture)
			res.Posture = &p
		}
		for _, m := range out.More {
			res.More = append(res.More, boxPostureOf(m))
		}
		for _, h := range out.ExtraHosts {
			if e, ok := secassess.BoxExtraHostOf(h); ok {
				res.ExtraHosts = append(res.ExtraHosts, e)
			}
		}
		return res
	}
	d := s.boxRestartDeps(cfg)
	d.Execute = execute
	d.OnEnd = func(ctx context.Context, run secassesssvc.Run) {
		s.securityAssessAudit(ctx, reported, "end", run.ProjectRootHash, "", securityAssessBoxEndDetail(run))
	}
	if s.opts.Logger != nil {
		d.Logf = func(msg string, kv ...any) { s.opts.Logger.Warn(msg, kv...) }
	}
	return d
}

// boxRestartDeps are the ports the job and the restart pass share: the run record,
// the registry, the box cleanup and the redactor (what Observer keeps from a box is
// redacted when it is written, with the developer's own extra patterns too).
func (s *Server) boxRestartDeps(cfg config.Config) secassesssvc.BoxDeps {
	d := s.boxLiveDeps()
	d.Redact = scrub.NewWithExtra(cfg.Observer.Secrets.ExtraPatterns).String
	if seam := s.opts.Box; seam != nil {
		d.Cleanup = seam.Cleanup
	}
	return d
}

// boxExecExtraOf is what the plan's rules decided for the boxes other than the scan
// box: the hosts each may reach (the lists the person's consent named, which the run
// only ever narrows), the review's profile and the row's placeholder prefix.
func boxExecExtraOf(g secassess.BoxGate) secassesssvc.BoxExecExtra {
	x := secassesssvc.BoxExecExtra{PlaceholderPrefix: g.Row.Setup.PlaceholderPrefix}
	if g.RunBox {
		x.RunHosts = slices.Clone(g.RunAsk.AllowHosts)
	}
	if g.FetchBox {
		x.FetchHosts = slices.Clone(g.FetchAsk.AllowHosts)
	}
	if g.ReviewBox {
		x.ReviewHosts = slices.Clone(g.ReviewAsk.AllowHosts)
		x.ReviewProfile = g.Review.Profile
	}
	return x
}

// boxStepRawOf converts the seam's step to the pure core's, with no price for a
// review's tokens.
func boxStepRawOf(r dashapi.BoxStepRaw) secassess.BoxStepRaw { return boxStepRawPriced(r, nil) }

// boxStepRawPriced converts the seam's step to the pure core's. price prices a
// review's tokens by the machine's price table (nil: no figure).
func boxStepRawPriced(r dashapi.BoxStepRaw, price func(model string, promptTokens, completionTokens int64) (float64, bool)) secassess.BoxStepRaw {
	out := secassess.BoxStepRaw{
		Step: secassess.BoxStep(r.Step), Ran: r.Ran, NotRunReason: r.NotRunReason, EngineOutcome: r.EngineOutcome, EngineReason: r.EngineReason,
		EngineCanary: r.EngineCanary, Engine: r.Engine, Version: r.Version, Digest: r.Digest, Files: r.Files, Seconds: r.Seconds,
		FilesGiven: r.FilesGiven, Skipped: maps.Clone(r.Skipped), Copied: r.Copied, Notes: append([]string(nil), r.Notes...),
		Exit: r.Exit, HasExit: r.HasExit, Evidence: append([]string(nil), r.Evidence...),
	}
	for _, f := range r.Findings {
		out.Findings = append(out.Findings, secassess.BoxFinding{
			Step: secassess.BoxStep(f.Step), Engine: f.Engine, RuleID: f.RuleID, Level: f.Level, Message: f.Message, Path: f.Path,
			Line: f.Line, EndLine: f.EndLine, CWE: append([]string(nil), f.CWE...),
		})
	}
	if rv := r.Review; rv != nil {
		rr := &secassess.BoxReviewRaw{
			Provider: rv.Provider, Host: rv.Host, Model: rv.Model, Served: rv.Served, Summary: rv.Summary, Unstructured: rv.Unstructured,
			Skipped: maps.Clone(rv.Skipped), Bytes: rv.Bytes, Redacted: rv.Redacted, Truncated: rv.Truncated, HTTP: rv.HTTP,
			KeyIsPlaceholder: rv.KeyIsPlaceholder, Placeholder: rv.Placeholder, HostMessage: rv.HostMessage,
			Cost: secassess.BoxReviewCost{Paid: rv.Paid, Free: rv.Free, PromptTokens: rv.PromptTokens, CompletionTokens: rv.CompletionTokens, ReasoningTokens: rv.ReasoningTokens},
		}
		// A figure is shown only for a keyed model the table knows; a free model has none.
		if price != nil && rv.Paid && !rv.Free && (rv.PromptTokens > 0 || rv.CompletionTokens > 0) {
			if usd, ok := price(rv.Model, rv.PromptTokens, rv.CompletionTokens); ok {
				rr.Cost.Priced, rr.Cost.USD = true, usd
			}
		}
		for _, c := range rv.Comments {
			rr.Comments = append(rr.Comments, secassess.BoxReviewComment{Path: c.Path, Line: c.Line, Severity: c.Severity, Text: c.Text})
		}
		for _, f := range rv.Seen {
			rr.Seen = append(rr.Seen, secassess.BoxReviewSeen{Path: f.Path, Lines: f.Lines})
		}
		out.Review = rr
	}
	return out
}

func boxPostureOf(p dashapi.BoxPosture) secassess.BoxPostureRecord {
	return secassess.BoxPostureRecord{
		Box: p.Box, Network: p.Network, Isolation: p.Isolation, Hosts: append([]string(nil), p.Hosts...), Accepted: p.Accepted,
		Code: p.Code, Reason: p.Reason, Described: p.Described,
	}
}

// securityAssessBoxAuditSettings are the four box_* keys the box launch row
// records, one row per key (the coverage test fails for a key of the block that is
// neither here nor a row of another table). The line is the box job's own.
var securityAssessBoxAuditSettings = []struct {
	Key string
	Get func(a config.SecurityAssessmentsConfig) string
}{
	{"box_enabled", func(a config.SecurityAssessmentsConfig) string { return securityAssessOnOff(a.BoxEnabled) }},
	{"box_min_isolation", func(a config.SecurityAssessmentsConfig) string { return a.BoxMinIsolation }},
	{"box_steps", func(a config.SecurityAssessmentsConfig) string { return strings.Join(a.BoxSteps, "-") }},
	{"box_scan_minutes", func(a config.SecurityAssessmentsConfig) string { return strconv.Itoa(a.BoxScanMinutes) }},
}

// securityAssessBoxLaunchDetail is the launch audit row: closed words and counts
// only. It carries no path, no provider name, no host and no text.
func securityAssessBoxLaunchDetail(run secassesssvc.Run, a config.SecurityAssessmentsConfig) string {
	var b strings.Builder
	b.WriteString("run " + run.ID + " kind " + run.Kind + " box")
	if r := run.Box; r != nil {
		b.WriteString("; box steps=" + strconv.Itoa(len(r.Planned)) + " minutes=" + strconv.Itoa(r.Minutes) + " subfolder=" + securityAssessOnOff(r.Subdir != ""))
		// The source and the model review are closed words: no repository address, no
		// commit, no model name and no host is written here.
		b.WriteString(" source=" + securityAssessAuditWord(orWord(r.Source, "folder")) + " review=" + securityAssessOnOff(r.ReviewModel != ""))
	}
	b.WriteString("; settings")
	for _, row := range securityAssessBoxAuditSettings {
		b.WriteString(" " + row.Key + "=" + securityAssessAuditWord(row.Get(a)))
	}
	return b.String()
}

// securityAssessBoxEndDetail is the end audit row: the stop word and counts.
func securityAssessBoxEndDetail(run secassesssvc.Run) string {
	r := run.Box
	if r == nil {
		return "run " + run.ID + " kind " + run.Kind
	}
	d := "run " + run.ID + " kind " + run.Kind + " ended; stop_why=" + securityAssessAuditWord(orWord(r.StopWhy, "none")) + " steps=" + strconv.Itoa(len(r.Results)) +
		" findings=" + strconv.Itoa(r.Findings) + " phase=" + securityAssessAuditWord(r.Phase) +
		" boxes_deleted=" + securityAssessOnOff(r.BoxesGone) + " box_leftover=" + securityAssessOnOff(r.BoxLeftover) +
		" boxes=" + strconv.Itoa(1+len(r.More)) + " extra_hosts=" + securityAssessOnOff(!r.ExtraHostsOff && len(r.ExtraHosts) > 0)
	if r.Unscanned.Any() {
		d += " unscanned=" + strconv.Itoa(r.Unscanned.Total)
	}
	if run.Validation != nil {
		d += " validation=" + securityAssessAuditWord(run.Validation.State)
	}
	return d
}

// ---- the run row ----

// securityAssessBoxResultJS is one judged step on the run row: the record's closed
// words and counts, with the step's title and the sentence of its status so the
// page never words a status itself.
type securityAssessBoxResultJS struct {
	secassesssvc.BoxStepRec
	Title string `json:"title"`
	Words string `json:"words"`
	// Advice is what to do about the step's reason, in a sentence of its own ("Plan a run on a
	// smaller folder."), empty when the reason has none.
	Advice string `json:"advice,omitempty"`
	// CostWords is the review's cost as it is (paid, free, with a figure only when the
	// developer's cost display shows dollars); HostWords is what the model's host said
	// when it refused the request (its status and a short, key-free excerpt).
	CostWords string `json:"cost_words,omitempty"`
	HostWords string `json:"host_words,omitempty"`
}

// boxResultsView adds the step's title and the status sentence to each result. usd
// says the developer's cost display shows dollars: the review's cost carries a dollar
// figure only then, in its sentence and in the record's own field alike. provider
// names the model's provider for the cost sentence.
func boxResultsView(in []secassesssvc.BoxStepRec, usd bool, provider string) []securityAssessBoxResultJS {
	if len(in) == 0 {
		return nil
	}
	out := make([]securityAssessBoxResultJS, 0, len(in))
	for _, r := range in {
		title := r.Step
		if st, ok := secassess.BoxStepByID(r.Step); ok {
			title = st.Title
		}
		row := securityAssessBoxResultJS{
			BoxStepRec: r, Title: title, Advice: secassess.BoxStatusAdvice(secassess.BoxStatus(r.Status), r.Reason),
			Words: secassess.BoxStatusWordsCopied(secassess.BoxStatus(r.Status), r.Reason, r.Findings, r.Files, r.FilesGiven, r.Copied),
		}
		if r.Step == string(secassess.BoxReview) {
			row.Words = secassess.BoxStatusWordsCount(secassess.BoxStatus(r.Status), r.Reason, r.Comments)
			row.HostWords = secassess.BoxReviewHostWords(r.HostHTTP, r.HostMessage)
			if c := r.Cost; c != nil {
				row.CostWords = secassess.BoxReviewCostWords(provider, *c, usd)
				if !usd {
					// The record keeps the figure; the page is not handed a dollar figure
					// the developer's display does not show.
					q := *c
					q.USD, q.Priced = 0, false
					row.Cost = &q
				}
			}
		}
		out = append(out, row)
	}
	return out
}

// securityAssessBoxJS is a box run's part of the runs list: closed words and
// counts, the posture the sandbox reported, and the live step count while the job
// is going.
type securityAssessBoxJS struct {
	Phase    string   `json:"phase"`
	Provider string   `json:"provider,omitempty"`
	Planned  []string `json:"planned"`
	// Source is "folder" or "repository"; Repo and Commit name the repository.
	Source string `json:"source,omitempty"`
	Repo   string `json:"repo,omitempty"`
	Commit string `json:"commit,omitempty"`
	// ReviewModel is the review step's model ("provider:model"; "" for a run without
	// one).
	ReviewModel string `json:"review_model,omitempty"`
	Done        int    `json:"done"`
	Current     string `json:"current,omitempty"`
	// Live says Done is the job's own count, read while it is going.
	Live     bool   `json:"live"`
	Subdir   string `json:"subdir,omitempty"`
	Files    int    `json:"files"`
	Bytes    int64  `json:"bytes"`
	Excluded int    `json:"excluded"`
	// Scanned is the most files any step that scans read: the true count of a run
	// whose steps ran on this machine, where Files (the copy into a box) is 0.
	Scanned int                         `json:"scanned,omitempty"`
	Minutes int                         `json:"minutes,omitempty"`
	Posture *secassess.BoxPostureRecord `json:"posture,omitempty"`
	// More are the readings of the run, fetch and review boxes (Posture is the scan
	// box's), each naming its box.
	More []secassess.BoxPostureRecord `json:"more,omitempty"`
	// ExtraHosts are the extra hosts the run's boxes were allowed to reach and
	// ExtraHostsOff says they were switched off for the run.
	ExtraHosts    []secassess.BoxExtraHost    `json:"extra_hosts,omitempty"`
	ExtraHostsOff bool                        `json:"extra_hosts_off,omitempty"`
	Results       []securityAssessBoxResultJS `json:"results,omitempty"`
	StopWhy       string                      `json:"stop_why,omitempty"`
	StopWords     string                      `json:"stop_words,omitempty"`
	// Unscanned is set when files of a fetched repository were not unpacked: the
	// assessment is incomplete. Words is the sentence, Files the first names (spelled
	// out) each with its reason in words, Note says when the list holds fewer than
	// Total.
	Unscanned *securityAssessBoxUnscannedJS `json:"unscanned,omitempty"`
	// BoxesGone says every box the run made is confirmed deleted; BoxLeftover says a
	// box could not be confirmed deleted (it is in the leftover list of Terminals >
	// Settings > Hosted sandboxes).
	BoxesGone      bool       `json:"boxes_gone"`
	BoxLeftover    bool       `json:"box_leftover"`
	Findings       int        `json:"findings"`
	Unwritable     int        `json:"unwritable,omitempty"`
	CheckpointLost bool       `json:"checkpoint_lost,omitempty"`
	StartedAt      time.Time  `json:"started_at"`
	EndedAt        *time.Time `json:"ended_at,omitempty"`
}

// securityAssessBoxUnscannedJS is the incomplete-assessment part of a box run's row.
type securityAssessBoxUnscannedJS struct {
	Total int                                `json:"total"`
	Words string                             `json:"words"`
	Note  string                             `json:"note,omitempty"`
	Files []securityAssessBoxUnscannedFileJS `json:"files"`
}

// securityAssessBoxUnscannedFileJS is one file that was not unpacked: its name,
// spelled out, and why in words.
type securityAssessBoxUnscannedFileJS struct {
	Name string `json:"name"`
	Why  string `json:"why"`
}

// boxUnscannedOf is the core's value for what the daemon reported (the names are
// spelled out there; the core spells them out again, which changes nothing).
func boxUnscannedOf(u dashapi.BoxUnscanned) secassess.BoxUnscanned {
	files := make([]secassess.BoxUnscannedFile, 0, len(u.Files))
	for _, f := range u.Files {
		files = append(files, secassess.BoxUnscannedFile{Name: f.Name, Why: f.Why})
	}
	return secassess.NewBoxUnscanned(u.Total, files)
}

// boxUnscannedView is the run row's words for a run with files that were not
// unpacked; nil for a run with none. The names are spelled out here too (a record
// from any source is shown the same way).
func boxUnscannedView(u *secassess.BoxUnscanned) *securityAssessBoxUnscannedJS {
	if !u.Any() {
		return nil
	}
	v := &securityAssessBoxUnscannedJS{Total: u.Total, Words: secassess.BoxUnscannedWords(*u), Note: secassess.BoxUnscannedListNote(*u), Files: []securityAssessBoxUnscannedFileJS{}}
	for _, f := range u.Files {
		name, _ := secassess.BoxEscapePath(f.Name)
		v.Files = append(v.Files, securityAssessBoxUnscannedFileJS{Name: name, Why: secassess.BoxUnscannedWhy(f.Why)})
	}
	return v
}

// securityAssessBoxView is the box part of a run's row, nil for a run that is not
// a box job. reg is the registry (its live count wins while the job is going); usd
// says the developer's cost display shows dollars.
func securityAssessBoxView(r secassesssvc.Run, reg *secassesssvc.Runners, usd bool) *securityAssessBoxJS {
	b := r.Box
	if b == nil {
		return nil
	}
	js := &securityAssessBoxJS{
		Phase: b.Phase, Provider: b.Provider, Planned: append([]string{}, b.Planned...), Done: b.Done, Current: b.Current, Subdir: b.Subdir,
		Source: b.Source, Repo: secassess.CleanText(b.Repo, 200), Commit: b.Commit, ReviewModel: b.ReviewModel,
		Files: b.Files, Bytes: b.Bytes, Excluded: b.Excluded, Minutes: b.Minutes, Posture: b.Posture, More: slices.Clone(b.More),
		ExtraHostsOff: b.ExtraHostsOff, Results: boxResultsView(b.Results, usd, boxProviderTitle(b.ReviewModel)), StopWhy: b.StopWhy,
		StopWords: secassess.BoxStopWords(b.StopWhy), BoxesGone: b.BoxesGone, BoxLeftover: b.BoxLeftover, Findings: b.Findings,
		Unwritable: b.Unwritable, CheckpointLost: b.CheckpointLost, StartedAt: b.StartedAt, Unscanned: boxUnscannedView(b.Unscanned),
	}
	for _, h := range b.ExtraHosts {
		if e, ok := secassess.BoxExtraHostOf(h); ok {
			js.ExtraHosts = append(js.ExtraHosts, e)
		}
	}
	for _, x := range b.Results {
		if x.Step != string(secassess.BoxReview) {
			js.Scanned = max(js.Scanned, x.Files)
		}
	}
	if !b.EndedAt.IsZero() {
		t := b.EndedAt
		js.EndedAt = &t
	}
	if done, planned, live := reg.Progress(r.ID); live {
		js.Done, js.Live = done, true
		if planned > len(js.Planned) {
			js.Planned = append(js.Planned, make([]string, planned-len(js.Planned))...)
		}
	}
	return js
}

// ---- stop and delete-data ----

// securityAssessBoxDeleteData removes the result files of a box run from its run
// folder (the side data goes through the shared path). A run that is going is
// refused: its files do not exist yet and Stop is the way to end it. It reports
// whether the route goes on.
func (s *Server) securityAssessBoxDeleteData(w http.ResponseWriter, ctx context.Context, run secassesssvc.Run) bool {
	if run.Box == nil {
		return true
	}
	if s.boxLiveDeps().RunLive(run) {
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "the run is still going: stop it first", "code": codeRunStillRunning})
		return false
	}
	if err := secassesssvc.DeleteBoxFiles(s.securityAssessProjectRoot(ctx, run.ProjectRootHash), run.ID); err != nil {
		writeErrStatus(w, err, http.StatusInternalServerError)
		return false
	}
	return true
}

// ---- the restart pass ----

// SecAssessBoxRestart is the daemon's restart pass for the box assessment: a run
// whose record says its job is running and whose owner process is gone (the daemon
// stopped, crashed or lost power) has its boxes deleted, is marked interrupted,
// and gets its result from the checkpoint. A run another live process owns is
// left alone. A run never reads "running" after its daemon died. It reports how
// many runs it finished. cleanup deletes a run's boxes (the same function the job
// uses); startToken names a process's start so an owner is told from a recycled
// process id.
func SecAssessBoxRestart(ctx context.Context, st *store.Store, runs *secassesssvc.Store, cfg config.Config, now time.Time, startToken func(pid int) (string, bool), cleanup func(ctx context.Context, runID string) error) int {
	if st == nil || runs == nil {
		return 0
	}
	index, err := securityProjectIndex(ctx, st)
	if err != nil {
		index = nil
	}
	d := secassesssvc.BoxDeps{
		Runs: runs, Runners: secassesssvc.SharedRunners(runs.RecordPath()), StartToken: startToken, Cleanup: cleanup,
		Redact: scrub.NewWithExtra(cfg.Observer.Secrets.ExtraPatterns).String,
	}
	return secassesssvc.RestartBox(ctx, d, func(r secassesssvc.Run) string { return index[r.ProjectRootHash].Root }, now)
}

// securityAssessBodyKind reads a held launch body for the assessment it names and
// returns the kind when Observer runs it itself (the LLM red team or the box
// assessment). A body that does not decode, or names no kind, is none.
func securityAssessBodyKind(body []byte) (secassess.Kind, bool) {
	var b struct {
		Assessment string `json:"assessment"`
	}
	if json.Unmarshal(body, &b) != nil {
		return secassess.Kind{}, false
	}
	k, ok := secassess.KindByID(b.Assessment)
	return k, ok && k.DaemonRun()
}
