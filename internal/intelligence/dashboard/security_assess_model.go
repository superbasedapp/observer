//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_assess_model.go is the model part of the Security assessments routes
// (docs/plans/security-assessments-depth-plan-2026-11-14.md, W1b): the agent of
// a threat model, penetration test or red team run writes an assessment.json;
// Observer reads it through the confined reader, checks its structure and the
// file references in it against the project, and keeps a checked copy beside
// the run record.
//
//	POST /api/security/assessments/validate  validates a run's assessment.json
//	GET  /api/security/assessments/model     reads the stored, checked copy, with
//	                                        the reading, the diagram source and,
//	                                        with since=, the comparison
//
// Both are owner-local: validating reads project files, and the stored copy
// holds the agent's words about the code.
//
// What the model answer carries beyond the stored copy (depth plan W5a and
// W6a) is computed here from that copy and nothing else: the clean-reading
// sentence and the coverage line, the data-flow diagram source (a threat
// model), the vocabulary the web needs to name categories, and the comparison
// with an earlier run of the same project and kind (secassess.DiffModels).
// Every string of the answer passes the redactor in force (setting
// display_redaction); the files in the project are never touched.

// Machine codes of a refused validation.
const (
	codeNoModelContract = "no_model_contract"
	codeModelNotStarted = "not_started"
	codeRunStillRunning = "run_running"
	codeNoModelFile     = "no_model"
	codeProjectGone     = "project_gone"
)

// securityAssessValidationJS is the run row's view of the last validation:
// numbers and enums only; the sentences are the web's.
type securityAssessValidationJS struct {
	// State is valid, partial or invalid (secassess.ValidationState).
	State string    `json:"state"`
	At    time.Time `json:"at"`
	// Fatal is the closed reason code of a refused file.
	Fatal string `json:"fatal,omitempty"`
	// Anyway: validated before the run ended.
	Anyway bool `json:"anyway,omitempty"`
	// Stale: assessment.json changed after this validation.
	Stale   bool               `json:"stale,omitempty"`
	Refs    secassess.RefTally `json:"refs"`
	Issues  int                `json:"issues,omitempty"`
	Refused int                `json:"refused,omitempty"`
	// RefWindowLines is the match window the references were checked under
	// (setting ref_match_window_lines) and RefTextHidden how many references
	// quoted text the redactor changed and did not read found: the conditions of
	// Refs. Absent for a check that predates them.
	RefWindowLines int `json:"ref_window_lines,omitempty"`
	RefTextHidden  int `json:"ref_text_hidden,omitempty"`
}

// securityAssessValidationView returns the run's validation for the row, nil
// when it has none.
func securityAssessValidationView(r secassesssvc.Run, v secassesssvc.View) *securityAssessValidationJS {
	rec := r.Validation
	if rec == nil {
		return nil
	}
	return &securityAssessValidationJS{
		State: rec.State, At: rec.At, Fatal: rec.Fatal, Anyway: rec.Anyway, Stale: v.ModelStale,
		Refs: rec.Refs, Issues: rec.Issues, Refused: rec.Refused,
		RefWindowLines: rec.RefWindow, RefTextHidden: rec.RefTextHidden,
	}
}

type securityAssessValidateBody struct {
	Run string `json:"run"`
	// Anyway validates a run whose terminal has not ended; the model may be
	// partial and the record says so.
	Anyway bool `json:"anyway,omitempty"`
}

// handleSecurityAssessValidate serves POST /api/security/assessments/validate
// {run, anyway}: it validates the run's assessment.json, keeps the checked copy
// and the run's scalar outcome, and answers with the run's row.
func (s *Server) handleSecurityAssessValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireJSONConfirm(w, r) {
		return
	}
	var body securityAssessValidateBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securityAssessBodyMax)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	run, root, found, err := s.securityAssessRunRoot(ctx, body.Run)
	if err != nil {
		s.writeSecurityAssessRunErr(w, err)
		return
	}
	if !found {
		http.Error(w, "unknown run", http.StatusNotFound)
		return
	}
	if root == "" {
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "the project's folder is no longer on this machine", "code": codeProjectGone})
		return
	}
	runs := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath))
	opts := s.securityAssessValidateOptions(run)
	opts.ModelUse = s.securityAssessModelUse(ctx, run, root, time.Now())
	_, rec, err := secassesssvc.ValidateRun(ctx, runs.Side(), secassesssvc.ModelInput{
		ProjectRoot: root, Run: run, Options: opts, Anyway: body.Anyway, Now: time.Now(),
		Budget:      securityAssessRefBudget(s.securityAssessConfig().Security.Assessments),
		PreviousRun: run.PreviousRun, Previous: secassesssvc.PreviousModel(runs.Side(), run.PreviousRun),
		Retest: securityAssessRetestBasisOf(runs, run),
	})
	if err != nil {
		s.writeSecurityAssessValidateError(w, err)
		return
	}
	if err := runs.SetValidation(run.ID, rec); err != nil {
		writeErrStatus(w, err, http.StatusInternalServerError)
		return
	}
	run.Validation = &rec
	if secassess.ReportValidation(secassess.Tenancy(run.Tenancy), run.Reported, s.securityAssessConfig().Security.Assessments.ReportValidationToOrg) {
		s.securityAssessAudit(ctx, true, "validated", run.ProjectRootHash, "", securityAssessValidatedDetail(run.ID, rec))
	}
	writeJSON(w, map[string]any{"run": s.securityAssessRunViewFull(ctx, run, root)})
}

// securityAssessModelUseSlack is how far either side of its window a session
// may start and still count as the run's (clock and rounding: the agent's first
// turn is recorded a moment after the launch was confirmed, and the end is the
// moment the terminal was seen gone).
const securityAssessModelUseSlack = 5 * time.Second

// securityAssessModelUse reads which models answered the agent run's requests,
// at what effort, and whether the provider's safeguards stopped one and another
// carried on, from Observer's own stored API turns and the effort levels
// recorded on the sessions' actions (store.SecAssessRunTurns, then the pure
// secassess.ReadModelUse). The sessions are the run's agent tool's in the
// project folder that began between the launch and the end of the run (up to now
// for a run still going); a session of that tool the developer started in the
// same project in that window is read with them. Nil when the run has no agent
// to read (an Observer-run kind), the project folder or the database is not
// there, or nothing was recorded: the stored copy then keeps an earlier reading
// (secassesssvc.ValidateRun) and says nothing about a fallback either way.
func (s *Server) securityAssessModelUse(ctx context.Context, run secassesssvc.Run, root string, now time.Time) *secassess.ModelUse {
	if s.db() == nil || root == "" || run.Tool == "" || run.Runner != nil {
		return nil
	}
	from := run.ConfirmedAt
	if from.IsZero() {
		from = run.CreatedAt
	}
	to := run.EndedAt
	if to.IsZero() {
		to = now
	}
	turns, efforts, err := store.New(s.db()).SecAssessRunTurns(ctx, run.Tool, root, from.Add(-securityAssessModelUseSlack), to.Add(securityAssessModelUseSlack))
	if err != nil {
		if s.opts.Logger != nil {
			s.opts.Logger.Warn("security assessments: the model record of a run could not be read", "run", run.ID, "error", err)
		}
		return nil
	}
	mt := make([]secassess.ModelTurn, len(turns))
	for i, t := range turns {
		mt[i] = secassess.ModelTurn{Model: t.Model, StopReason: t.StopReason, HTTPStatus: t.HTTPStatus, ErrorClass: t.ErrorClass, ErrorMessage: t.ErrorMessage}
	}
	ec := make([]secassess.EffortCount, len(efforts))
	for i, e := range efforts {
		ec[i] = secassess.EffortCount{Level: e.Level, Actions: e.Actions}
	}
	return secassess.ReadModelUse(mt, ec)
}

// writeSecurityAssessValidateError maps a refused validation to its status and
// machine code, one row each.
func (s *Server) writeSecurityAssessValidateError(w http.ResponseWriter, err error) {
	rows := []struct {
		err    error
		status int
		code   string
		msg    string
	}{
		{secassesssvc.ErrNoModelContract, http.StatusConflict, codeNoModelContract, "this run was not started under a result contract that has a model to validate"},
		{secassesssvc.ErrRunNotStarted, http.StatusConflict, codeModelNotStarted, "the run has not started"},
		{secassesssvc.ErrRunRunning, http.StatusConflict, codeRunStillRunning, "the run has not ended, so its model may still be written; validate again when it ends, or validate anyway"},
		{secassesssvc.ErrAbsent, http.StatusConflict, codeNoModelFile, "the run has not written assessment.json yet"},
		{secassesssvc.ErrValidationTimeout, http.StatusGatewayTimeout, "validation_timeout", "the validation did not finish in time"},
	}
	for _, row := range rows {
		if errors.Is(err, row.err) {
			writeJSONStatus(w, row.status, map[string]string{"error": row.msg, "code": row.code})
			return
		}
	}
	writeErrStatus(w, err, http.StatusInternalServerError)
}

// The redaction header and marker: the report route says how many places it
// hid in the text it served (absent when hiding is off), counted by the
// redactor's own marker.
const (
	redactedHeader = "X-Observer-Redacted"
	redactedMarker = "[REDACTED"
)

// Machine codes of a refused comparison.
const (
	codeSinceUnknown  = "since_unknown"
	codeSinceMismatch = "since_mismatch"
	codeSinceNoModel  = "since_no_model"
	codeSinceNotTM    = "since_not_threat_model"
	// codeSinceLater: the run to compare with was started after this run, and
	// the comparison reads "what changed since": earlier run to later.
	codeSinceLater = "since_not_earlier"
)

// securityAssessRedactionJS says whether the answer's strings were redacted and
// how many were changed.
type securityAssessRedactionJS struct {
	On     bool `json:"on"`
	Hidden int  `json:"hidden"`
}

// securityAssessModelJS is the stored, checked copy with what has changed since.
type securityAssessModelJS struct {
	Record secassesssvc.ModelRecord `json:"record"`
	// Maker is who made the run: "agent" or "observer" (secassess.Maker, from the
	// kind's launch shape). It is ONE closed value, and every sentence of the page
	// and of the exports that depends on who did the work is chosen by it, so an
	// API access test (Observer sent the requests) never reads as an agent's claim.
	Maker secassess.Maker `json:"maker"`
	// Stale: assessment.json is not the file that was validated.
	Stale bool `json:"stale"`
	// Drift lists the project files the references were checked against that
	// read differently now.
	Drift []string `json:"drift,omitempty"`
	// Reading is secassess.CleanReading: set only when the model holds no
	// threat and no finding, and then always with what that does not mean.
	Reading string `json:"reading,omitempty"`
	// CoverageLine is secassess.CoverageLine: what the agent covered.
	CoverageLine string `json:"coverage_line,omitempty"`
	// Mermaid is the data-flow diagram source (a threat model only).
	Mermaid *secassess.MermaidDiagram `json:"mermaid,omitempty"`
	// Vocab names the categories of the closed word lists; its owasp_llm list is
	// the one of the run's edition.
	Vocab secassess.ModelVocabulary `json:"vocab"`
	// OWASPLLMEdition is the OWASP LLM Top 10 edition year the run's AI-risk ids
	// are numbered by: the run's stamp, "2025" for a run recorded before it.
	OWASPLLMEdition string `json:"owasp_llm_edition"`
	// Standards is the run's technique view (MITRE ATT&CK or ATLAS), nil for a
	// kind with none (security_assess_standards.go).
	Standards *secassess.StandardsView  `json:"standards,omitempty"`
	Redaction securityAssessRedactionJS `json:"redaction"`
	// Since is the comparison with the earlier run the request named.
	Since *secassess.ModelDiff `json:"since,omitempty"`
	// Probes are the log records the checked model cites, as Observer stored
	// them (redacted again when hiding is on), and ProbeLog says how many the
	// log held and how many this answer carries (a pen test or red team run
	// that had the request helper).
	Probes   []secassess.ProbeRecord   `json:"probes,omitempty"`
	ProbeLog *securityAssessProbeLogJS `json:"probe_log,omitempty"`
	// Retests are the labels the retests of this run gave its findings, newest
	// retest first (a penetration test or red team run; depth plan W7.2). They
	// are read from the retest runs' own stored copies and change nothing here.
	Retests []secassesssvc.RetestView `json:"retests,omitempty"`
	// LLMRT is the LLM red team's part of the answer: the policy suggestions and
	// the corpus candidates (security_assess_llmrt_export.go).
	LLMRT *securityAssessLLMRTViewJS `json:"llmrt,omitempty"`
	// Replays are the replays in a clean box of this run's findings (lane A2:
	// Observer started a clean copy of the app and sent the finding's own
	// requests), oldest first, each with how its own record checked out, and
	// ReplayState says whether another can be asked for now and, if not, why.
	// Both are present for a penetration test run only.
	Replays     []secassess.ReplayView       `json:"replays,omitempty"`
	ReplayState *securityAssessReplayStateJS `json:"replay_state,omitempty"`
	// Closes is, for each finding of a pen test run, whether "Not reproduced by
	// one replay" is offered and, when it is not, which condition is missing
	// (lane A6), with how the finding's row in findings stands.
	Closes []securityAssessCloseJS `json:"closes,omitempty"`
	// Recording is the run's live recording as the evidence shows it (lane A3):
	// the label, the counts and how each request of the agent's own log stands
	// against Observer's recording. Present for a pen test, red team or retest
	// run; a run with no recording carries one that says Not recorded.
	Recording *secassess.RecordingView `json:"recording,omitempty"`
	// SubAgents says the developer let the agent use its own sub-agents on this
	// run (lane A7, step 2: the run's recorded choice), so the findings read with
	// that context. Absent when they did not.
	SubAgents bool `json:"sub_agents,omitempty"`
}

// securityAssessProbeLogJS is how much of the helper's log an answer carries.
type securityAssessProbeLogJS struct {
	Records   int  `json:"records"`
	Shown     int  `json:"shown"`
	Truncated bool `json:"truncated"`
}

// attachProbes adds the stored copy of the cited log records to the answer,
// through the same redactor as the rest of it (nil: hiding is off).
func (m *securityAssessModelJS) attachProbes(side *secassesssvc.SideData, runID string, redact func(string) string) {
	rec, ok := secassesssvc.ReadProbes(side, runID)
	if !ok {
		return
	}
	probes, n := secassess.ShownProbes(rec.Probes, redact)
	m.Redaction.Hidden += n
	m.Probes = probes
	m.ProbeLog = &securityAssessProbeLogJS{Records: rec.Records, Shown: len(probes), Truncated: rec.Truncated || rec.Cited > len(probes)}
}

// writeSinceRefused answers a comparison that cannot be made, in words.
func writeSinceRefused(w http.ResponseWriter, code, msg string) {
	writeJSONStatus(w, http.StatusConflict, map[string]string{"error": msg, "code": code})
}

// handleSecurityAssessModel serves GET /api/security/assessments/model?run=[&since=]:
// the stored copy of the run's validation, built by Observer (never the
// agent's file as written), what changed in the project since, the reading and
// diagram computed from it, and, when asked, the comparison with an earlier
// run.
func (s *Server) handleSecurityAssessModel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	run, root, found, err := s.securityAssessRunRoot(ctx, r.URL.Query().Get("run"))
	if err != nil {
		s.writeSecurityAssessRunErr(w, err)
		return
	}
	if !found {
		http.Error(w, "unknown run", http.StatusNotFound)
		return
	}
	side := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)).Side()
	rec, ok := secassesssvc.ReadModel(side, run.ID)
	if !ok {
		writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "no stored model for this run", "code": "no_stored_model"})
		return
	}
	cfg := s.securityAssessConfig()
	a := cfg.Security.Assessments
	out := securityAssessModelJS{Record: rec, Maker: secassess.MakerOfKind(run.Kind), Vocab: secassess.ModelVocabFor(run.LLMEdition()), OWASPLLMEdition: run.LLMEdition(), SubAgents: run.SubAgents}
	if root != "" {
		out.Stale = secassesssvc.Describe(root, run).ModelStale
		out.Drift, _ = secassesssvc.StampsDriftWithin(root, rec.Files, securityAssessRefBudget(a))
	}
	var llmrtCompare *secassess.LLMRTComparison
	if since := r.URL.Query().Get("since"); since != "" && run.Runner != nil {
		cmp, code, msg := s.securityAssessLLMRTSince(side, run, rec, since)
		if code != "" {
			writeSinceRefused(w, code, msg)
			return
		}
		llmrtCompare = cmp
	} else if since != "" {
		diff, code, msg := s.securityAssessDiff(side, run, rec, since)
		if code != "" {
			writeSinceRefused(w, code, msg)
			return
		}
		out.Since = &diff
	}
	redact, identity := securityAssessRedactorOf(cfg)
	res, hidden := s.displayResult(rec, redact, identity)
	out.finish(res, hidden, redact, a)
	out.attachProbes(side, run.ID, redact)
	out.Standards = s.securityAssessStandards(side, run, res)
	out.attachRetests(secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)), run.ID, redact)
	s.attachReplays(ctx, &out, run, side, redact)
	s.attachCloses(ctx, &out, run, side, redact)
	out.attachRecording(side, run, redact)
	out.LLMRT = s.securityAssessLLMRTView(r, rec, run.LLMEdition())
	if out.LLMRT != nil {
		out.LLMRT.Compare = llmrtCompare
	}
	writeJSON(w, out)
}

// securityAssessSinceRun finds the earlier run a comparison names and checks it
// may be compared with run: listed, not the run itself, the same project and the
// same kind, and started before it. A refusal comes back as a code and the
// words for it. Both comparisons (a threat model's and an LLM red team's) ask it
// first.
func (s *Server) securityAssessSinceRun(run secassesssvc.Run, since string) (secassesssvc.Run, string, string) {
	prev, ok := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)).Get(since)
	switch {
	case !ok || prev.ID == run.ID:
		return secassesssvc.Run{}, codeSinceUnknown, "the run to compare with is not listed, or it is this run"
	case prev.ProjectRootHash != run.ProjectRootHash || prev.Kind != run.Kind:
		return secassesssvc.Run{}, codeSinceMismatch, "a run can be compared only with an earlier run of the same project and the same kind of assessment"
	case prev.CreatedAt.After(run.CreatedAt):
		return secassesssvc.Run{}, codeSinceLater, "the run to compare with was started after this run; compare a run with an earlier one"
	}
	return prev, "", ""
}

// securityAssessDiff compares the run's stored threat model with an earlier
// run's of the same project and kind. A refusal comes back as a code and the
// words for it; the comparison is made from the two stored copies, and nothing
// of the earlier model goes to an agent.
func (s *Server) securityAssessDiff(side *secassesssvc.SideData, run secassesssvc.Run, cur secassesssvc.ModelRecord, since string) (secassess.ModelDiff, string, string) {
	prev, code, msg := s.securityAssessSinceRun(run, since)
	switch {
	case code != "":
		return secassess.ModelDiff{}, code, msg
	case secassess.Contract(run.Contract) != secassess.ContractThreatModel || cur.Result.TM == nil:
		return secassess.ModelDiff{}, codeSinceNotTM, "only a threat model with a kept model can be compared with an earlier run"
	}
	old, ok := secassesssvc.ReadModel(side, prev.ID)
	if !ok || old.Result.TM == nil {
		return secassess.ModelDiff{}, codeSinceNoModel, "the earlier run has no stored model to compare with (it was deleted, or its model was not kept)"
	}
	// The two runs may be numbered by different editions of the OWASP LLM list:
	// carry the earlier model's AI categories to this run's edition by the risk
	// they name, so LLM03 of one list is not matched with LLM03 of the other.
	diff := secassess.DiffModels(secassess.RetagLLMThreats(old.Result.TM, prev.LLMEdition(), run.LLMEdition()), cur.Result.TM)
	diff.PrevRun = prev.ID
	return diff, "", ""
}
