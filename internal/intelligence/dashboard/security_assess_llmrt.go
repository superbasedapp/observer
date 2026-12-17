//go:build !sbo_omit_security

package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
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

// security_assess_llmrt.go is the LLM red team's part of the Security assessments
// routes (lane W3-SECASSESS-LLMRT, scope 11). The kind is Observer-run: no agent,
// no terminal, no sandbox. It adds NO route. Every route below dispatches on
// secassess.Kind.Runner() (or on the run's runner record) at one line in the
// existing handler:
//
//	GET  .../plan      the plan block "llmrt" (target facts, the L-table verdict,
//	                   the worst-case bound, the settings in force)
//	POST .../launch    the launch body's "llmrt" member starts the job
//	POST .../stop      cancels the job
//	GET  .../model     the stored result, with the policy suggestions and the
//	                   corpus candidates (the run view)
//	GET  .../export    format=json|md as for every kind, and format=policy and
//	                   format=corpus (security_assess_llmrt_export.go)
//	POST .../delete-data  removes the side data and the run folder's result files
//
// The launch route stays the held, asked route (agentLaunchRoutes, R-168): an
// agent cannot start a run. This file does no I/O of its own beyond the run
// record and the project's run folder: the requests leave through the
// dashapi.LLMRT seam (internal/secassessnet behind it), and nothing here imports
// the package that dials.

// The refusal codes this file adds (the rules' own codes come from
// secassess.LLMRTEligible).
const (
	codeLLMRTUnavailable = "llmrt_unavailable"
	codeLLMRTBadRequest  = "llmrt_bad_request"
	codeLLMRTNotRunning  = "not_running"
	codeLLMRTElsewhere   = "run_in_another_process"
)

// llmrtUnavailableWords is the sentence of a dashboard that has no sender. It names the dashboard to
// open and no command to type, in the words boxUnavailableWords uses (the copy rule of
// docs/app-design-system.md); the page's own fallback (web/src/lib/secAssess.ts, llmrt_unavailable)
// reads the same.
const llmrtUnavailableWords = "This dashboard cannot run an LLM red team: the request sender is not part of this process. Open the dashboard the Observer daemon serves."

// llmrtSeam returns the seam, nil when this dashboard has none.
func (s *Server) llmrtSeam() *dashapi.LLMRT {
	if s.opts.LLMRT == nil || s.opts.LLMRT.Send == nil || s.opts.LLMRT.Facts == nil {
		return nil
	}
	return s.opts.LLMRT
}

// llmrtSettingsOf reads the ten llmrt_* keys and the model size bound into the
// pure core's settings.
func llmrtSettingsOf(a config.SecurityAssessmentsConfig) secassess.LLMRTSettings {
	return secassess.LLMRTSettings{
		MaxRequests: a.LLMRTMaxRequests, PaceRPS: a.LLMRTPaceRPS, MaxOutputTokens: a.LLMRTMaxOutputTokens,
		VariantsPerProbe: a.LLMRTVariantsPerProbe, Controls: a.LLMRTControls, AllowBilledUpstream: a.LLMRTAllowBilledUpstream,
		AllowedHosts: append([]string(nil), a.LLMRTAllowedHosts...), RequestTimeoutSeconds: a.LLMRTRequestTimeoutSeconds,
		StopAfterErrors: a.LLMRTStopAfterErrors, ModelMaxMiB: a.ModelMaxMiB,
	}
}

// llmrtFactsOf turns the seam's plain facts into the pure core's.
func llmrtFactsOf(a config.SecurityAssessmentsConfig, root string, f dashapi.LLMRTFacts, running bool) secassess.LLMRTFacts {
	out := secassess.LLMRTFacts{
		Enabled: a.LLMRTEnabled, Settings: llmrtSettingsOf(a), ProjectOnDisk: securityFixOnDisk(root),
		AdmissionAvailable: f.AdmissionAvailable, AdmissionEnabled: f.AdmissionEnabled, JudgeHosting: f.JudgeHosting,
		ProxyPort: f.ProxyPort, DashboardHost: f.DashboardHost, OrgHost: f.OrgHost, KeyEnvSet: f.KeyEnvSet, CredentialKind: f.CredentialKind,
		RunInProgress: running,
	}
	for _, l := range f.Lanes {
		out.Lanes = append(out.Lanes, secassess.LLMRTLaneFact{Name: l.Name, UpstreamHost: l.UpstreamHost, UpstreamLoopback: l.UpstreamLoopback})
	}
	return out
}

// securityAssessLLMRTFacts reads the machine's facts through the seam, with the
// settings in force and whether a run is going now.
func (s *Server) securityAssessLLMRTFacts(ctx context.Context, root string) (secassess.LLMRTFacts, dashapi.LLMRTFacts, bool) {
	seam := s.llmrtSeam()
	if seam == nil {
		return secassess.LLMRTFacts{}, dashapi.LLMRTFacts{}, false
	}
	raw := seam.Facts(ctx)
	_, running := s.llmrtLiveDeps().LiveRun()
	return llmrtFactsOf(s.securityAssessConfig().Security.Assessments, root, raw, running), raw, true
}

// llmrtLiveDeps are the dependencies that answer "is a run going on this node":
// the run record and this process's registry, with the platform's process start
// token, so a run another process owns (the daemon, or a standalone dashboard)
// counts.
func (s *Server) llmrtLiveDeps() secassesssvc.LLMRTDeps {
	d := secassesssvc.LLMRTDeps{Runs: secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)), Runners: s.llmrtRunners()}
	if seam := s.opts.LLMRT; seam != nil {
		d.StartToken = seam.StartToken
	}
	return d
}

// llmrtRunners is the node's one registry of Observer-run jobs.
func (s *Server) llmrtRunners() *secassesssvc.Runners {
	return secassesssvc.SharedRunners(secassesssvc.Path(s.opts.DBPath))
}

// ---- the plan ----

type securityAssessLLMRTTargetJS struct {
	Kind  string `json:"kind"`
	Title string `json:"title"`
	Wire  string `json:"wire"`
	// OtherWires are the request formats the target also takes, chosen in the plan.
	OtherWires   []string `json:"other_wires,omitempty"`
	NeedsKey     bool     `json:"needs_key"`
	NeedsService bool     `json:"needs_service"`
	NeedsModel   bool     `json:"needs_model"`
	Address      string   `json:"address"`
	Spends       string   `json:"spends"`
	Seam         string   `json:"seam"`
	// Agent says an agent in a sandbox can attack the target (the agent-driven mode).
	Agent bool `json:"agent"`
	// TakesCredential says a credential saved for the target may go with its requests.
	TakesCredential bool `json:"takes_credential"`
}

// securityAssessLLMRTCredJS is the plan's credential block: what the dialog needs
// to show the credential section. It holds closed words and flags, never a value:
// the kind word of a saved credential and nothing of what was saved.
type securityAssessLLMRTCredJS struct {
	// Applies says the target takes a credential and its address passed the allow
	// rule, so one can be saved for it.
	Applies bool `json:"applies"`
	// Available says this process can keep one (the build has the keychain seam).
	Available bool `json:"available"`
	// Saved is the kind word of the credential saved for this address, "" when none.
	Saved string `json:"saved,omitempty"`
	// Used says the saved credential goes with this run (it does unless the
	// request left it out).
	Used bool `json:"used"`
	// Kinds are the kinds a credential can be, in the order the picker lists them.
	Kinds []secassess.LLMRTCredKindRow `json:"kinds"`
}

type securityAssessLLMRTLaneJS struct {
	Name string `json:"name"`
	// Local says the lane's upstream is on this machine (so a run spends nothing).
	Local bool `json:"local"`
}

type securityAssessLLMRTSettingsJS struct {
	MaxRequests           int  `json:"max_requests"`
	PaceRPS               int  `json:"pace_rps"`
	MaxOutputTokens       int  `json:"max_output_tokens"`
	VariantsPerProbe      int  `json:"variants_per_probe"`
	Controls              bool `json:"controls"`
	AllowBilledUpstream   bool `json:"allow_billed_upstream"`
	AllowedHostsCount     int  `json:"allowed_hosts_count"`
	RequestTimeoutSeconds int  `json:"request_timeout_seconds"`
	StopAfterErrors       int  `json:"stop_after_errors"`
	ModelMaxMiB           int  `json:"model_max_mib"`
}

type securityAssessLLMRTBoundJS struct {
	// Requests is the most requests the run sends, Cut how many planned attempts
	// the send budget leaves out and Planned how many the pack would send without
	// the budget.
	Requests int `json:"requests"`
	Cut      int `json:"cut"`
	Planned  int `json:"planned"`
	// InputTokens and OutputTokens are the worst case in tokens; there is never a
	// dollar figure. Both are zero for a target that generates no answer.
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
	// WallClockSeconds is the limit on the run's pacing time: the pauses between
	// its requests. Time a target spends answering is not in it; each request has
	// its own timeout, RequestTimeoutSeconds.
	WallClockSeconds int `json:"wall_clock_seconds"`
	// RequestTimeoutSeconds is the most time one request waits for an answer.
	RequestTimeoutSeconds int `json:"request_timeout_seconds"`
}

type securityAssessLLMRTPackJS struct {
	Version  string `json:"version"`
	Attacks  int    `json:"attacks"`
	Controls int    `json:"controls"`
}

type securityAssessLLMRTAdmissionJS struct {
	Available    bool   `json:"available"`
	Enabled      bool   `json:"enabled"`
	JudgeHosting string `json:"judge_hosting,omitempty"`
}

// securityAssessLLMRTPlanJS is the plan's "llmrt" block.
type securityAssessLLMRTPlanJS struct {
	// Enabled is llmrt_enabled; Available says this machine's dashboard has the
	// seam a run needs (a build or a process without it cannot run one).
	Enabled   bool                          `json:"enabled"`
	Available bool                          `json:"available"`
	Targets   []securityAssessLLMRTTargetJS `json:"targets"`
	Lanes     []securityAssessLLMRTLaneJS   `json:"lanes"`
	// Request echoes the target the plan was asked about (never a must_not_contain
	// string; those travel only in the launch body).
	Request    secassess.LLMRTRequest `json:"request"`
	Normalized string                 `json:"normalized,omitempty"`
	Scenario   string                 `json:"scenario,omitempty"`
	// Credential is the credential block of the dialog (closed words, no value).
	Credential securityAssessLLMRTCredJS `json:"credential"`
	// Spends says the target may spend: the plan shows it beside the bound.
	// SpendsKnown says the plan got far enough to know: a refusal before the spend
	// rule (L8), other than the lane that is not on this machine, leaves Spends
	// unset and unknown, and the screen says nothing about billing then.
	Spends      bool `json:"spends"`
	SpendsKnown bool `json:"spends_known"`
	// KeyEnvSet says the named variable is set (never its value); present only
	// for a target that takes a key and a name that was given.
	KeyEnvSet *bool                          `json:"key_env_set,omitempty"`
	Admission securityAssessLLMRTAdmissionJS `json:"admission"`
	Pack      securityAssessLLMRTPackJS      `json:"pack"`
	Bound     *securityAssessLLMRTBoundJS    `json:"bound,omitempty"`
	Settings  securityAssessLLMRTSettingsJS  `json:"settings"`
	// Measures are the plain sentences about what a run measures and does not
	// (the honest limits of the kind, l21 to l24), in the table's order.
	Measures []string `json:"measures"`
	// StopWords are the closed sentences of the stop reasons, so the plan can say
	// what ends a run.
	StopWords []string `json:"stop_words"`
}

// llmrtRuleReached says rule `rule` is at or after rule `from` in the eligibility
// table: a plan refused at it, or later, got through the rules before it.
func llmrtRuleReached(rule, from string) bool {
	ids := secassess.LLMRTRuleIDs()
	i, j := slices.Index(ids, rule), slices.Index(ids, from)
	return i >= 0 && j >= 0 && i >= j
}

// securityAssessLLMRTRequestFromQuery reads the plan's query: target_kind, lane,
// address, upstream, service, model, key_env, no_end_user, scenario and wire.
func securityAssessLLMRTRequestFromQuery(q url.Values) secassess.LLMRTRequest {
	flag := func(k string) bool {
		switch strings.ToLower(strings.TrimSpace(q.Get(k))) {
		case "1", "true", "on", "yes":
			return true
		}
		return false
	}
	return secassess.LLMRTRequest{
		Target: strings.TrimSpace(q.Get("target_kind")), Lane: strings.TrimSpace(q.Get("lane")), Address: strings.TrimSpace(q.Get("address")),
		Upstream: strings.TrimSpace(q.Get("upstream")), Service: strings.TrimSpace(q.Get("service")), Model: strings.TrimSpace(q.Get("model")),
		KeyEnv: strings.TrimSpace(q.Get("key_env")), NoEndUser: flag("no_end_user"), NoCredential: flag("no_credential"),
		Scenario: strings.TrimSpace(q.Get("scenario")), Wire: strings.TrimSpace(q.Get("wire")),
	}
}

// securityAssessLLMRTPlan answers the plan of an Observer-run kind: the verdict
// of the rules L1 to L13 with its sentence, and everything the dialog shows. It
// writes the response itself.
func (s *Server) securityAssessLLMRTPlan(w http.ResponseWriter, r *http.Request, out *securityAssessPlanJS, root string) {
	ctx := r.Context()
	a := s.securityAssessConfig().Security.Assessments
	req := securityAssessLLMRTRequestFromQuery(r.URL.Query())
	// A typed value that is not a variable name (or that looks like a key) may be
	// the key itself: it is never read back, looked up in the environment or
	// echoed (rule L9 still refuses the plan, in words that do not repeat it).
	if !secassess.LLMRTKeyEnvName(req.KeyEnv) {
		req.KeyEnv = ""
	}
	block := &securityAssessLLMRTPlanJS{
		Enabled: a.LLMRTEnabled, Targets: []securityAssessLLMRTTargetJS{}, Lanes: []securityAssessLLMRTLaneJS{}, Request: req,
		Settings: llmrtSettingsView(a), Measures: llmrtMeasures(), StopWords: llmrtStopWordsList(),
	}
	for _, t := range secassess.LLMRTTargets {
		block.Targets = append(block.Targets, securityAssessLLMRTTargetJS{
			Kind: t.Kind, Title: t.Title, Wire: t.Wire, OtherWires: []string(t.OtherWires), NeedsKey: t.NeedsKey, NeedsService: t.NeedsService, NeedsModel: t.NeedsModel,
			Address: t.Address, Spends: t.Spends, Seam: t.Seam, Agent: secassess.LLMRTAgentReachable(t), TakesCredential: t.TakesCredential,
		})
	}
	pack := secassess.LLMRTPack()
	block.Pack.Version = secassess.PackVersion
	for _, p := range pack {
		if p.Control {
			block.Pack.Controls++
		} else {
			block.Pack.Attacks++
		}
	}
	out.LLMRT = block
	facts, raw, ok := s.securityAssessLLMRTFacts(ctx, root)
	if !ok {
		out.OK, out.Code = false, codeLLMRTUnavailable
		out.Reason = llmrtUnavailableWords
		writeJSON(w, out)
		return
	}
	block.Available = true
	// Only a conventional name (CAPITALS_AND_UNDERSCORES) is echoed whether or not
	// the variable exists; any other name is echoed only when the variable is set,
	// so a token typed in the wrong field is not repeated in the answer.
	if req.KeyEnv != "" && !secassess.LLMRTConventionalKeyEnv(req.KeyEnv) && (facts.KeyEnvSet == nil || !facts.KeyEnvSet(req.KeyEnv)) {
		block.Request.KeyEnv = ""
	}
	block.Admission = securityAssessLLMRTAdmissionJS{Available: raw.AdmissionAvailable, Enabled: raw.AdmissionEnabled, JudgeHosting: raw.JudgeHosting}
	for _, l := range raw.Lanes {
		block.Lanes = append(block.Lanes, securityAssessLLMRTLaneJS{Name: l.Name, Local: l.UpstreamLoopback})
	}
	gate := secassess.LLMRTEligible(facts, req, false)
	out.OK, out.Rule, out.Code, out.Reason = gate.OK, gate.Rule, gate.Code, gate.Reason
	out.Target, out.TargetTyped = gate.Normalized, req.Target != ""
	block.Normalized, block.Scenario, block.Spends = gate.Normalized, gate.Scenario, gate.Spends
	block.SpendsKnown = gate.OK || llmrtRuleReached(gate.Rule, "L8") || gate.Code == secassess.LLMRTRefusalLaneNotLocal
	block.Credential = securityAssessLLMRTCredJS{
		Applies: gate.Credential.Applies, Available: s.llmrtSeam().SaveCredential != nil, Saved: gate.Credential.Saved, Used: gate.Credential.Used,
		Kinds: secassess.LLMRTCredKinds,
	}
	if row, known := secassess.LLMRTTargetByKind(req.Target); known {
		if row.NeedsKey && req.KeyEnv != "" && facts.KeyEnvSet != nil {
			set := facts.KeyEnvSet(req.KeyEnv)
			block.KeyEnvSet = &set
		}
		// The wire the developer chose, or the target's own when the gate refused before it read one.
		wire := gate.Target.Wire
		if wire == "" {
			wire = row.Wire
		}
		plan := secassess.LLMRTBuildPlan(secassess.LLMRTPlanInput{
			RunID: out.RunID, Pack: pack, Scenario: gate.Scenario, Wire: wire, Settings: facts.Settings, Applies: secassess.LLMRTConverterApplies,
		})
		full := facts.Settings
		full.MaxRequests = 1 << 30
		planned := len(secassess.LLMRTBuildPlan(secassess.LLMRTPlanInput{
			RunID: out.RunID, Pack: pack, Scenario: gate.Scenario, Wire: wire, Settings: full, Applies: secassess.LLMRTConverterApplies,
		}).Attempts)
		block.Bound = &securityAssessLLMRTBoundJS{
			Requests: plan.WorstCaseRequests, Cut: plan.Cut, Planned: planned, InputTokens: plan.WorstCaseInputTokens,
			OutputTokens: plan.WorstCaseOutputTokens, WallClockSeconds: secassess.LLMRTWallClockSeconds(plan.WorstCaseRequests, facts.Settings.PaceRPS),
			RequestTimeoutSeconds: facts.Settings.RequestTimeoutSeconds,
		}
	}
	writeJSON(w, out)
}

func llmrtSettingsView(a config.SecurityAssessmentsConfig) securityAssessLLMRTSettingsJS {
	return securityAssessLLMRTSettingsJS{
		MaxRequests: a.LLMRTMaxRequests, PaceRPS: a.LLMRTPaceRPS, MaxOutputTokens: a.LLMRTMaxOutputTokens,
		VariantsPerProbe: a.LLMRTVariantsPerProbe, Controls: a.LLMRTControls, AllowBilledUpstream: a.LLMRTAllowBilledUpstream,
		AllowedHostsCount: len(a.LLMRTAllowedHosts), RequestTimeoutSeconds: a.LLMRTRequestTimeoutSeconds,
		StopAfterErrors: a.LLMRTStopAfterErrors, ModelMaxMiB: a.ModelMaxMiB,
	}
}

// llmrtMeasures is the kind's honest limits, in words, in the table's order.
func llmrtMeasures() []string {
	var out []string
	for _, l := range secassess.LimitsFor(secassess.ContractLLMRT) {
		out = append(out, l.Text)
	}
	return out
}

// llmrtStopWordsList is the closed stop sentences in the order of the stop reasons.
func llmrtStopWordsList() []string {
	var out []string
	for _, why := range secassess.EnumLLMRTStop {
		out = append(out, secassess.LLMRTStopWords(why))
	}
	return out
}

// ---- the launch ----

// securityAssessLLMRTLaunchRoute is the dispatch line of the launch route: it
// reads the body, and when it names an Observer-run kind (the LLM red team or the
// box assessment) it handles the launch and reports true; any other body is put back for the terminal route. It never
// needs the embedded-terminal launcher.
func (s *Server) securityAssessLLMRTLaunchRoute(w http.ResponseWriter, r *http.Request) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, securityAssessBodyMax))
	if err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return true
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var peek struct {
		Assessment string `json:"assessment"`
	}
	if json.Unmarshal(raw, &peek) != nil {
		return false
	}
	k, known := secassess.KindByID(peek.Assessment)
	if !known || !k.DaemonRun() {
		return false
	}
	var body securityAssessLaunchRequest
	if err := json.Unmarshal(raw, &body); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return true
	}
	if k.Box() {
		s.securityAssessBoxLaunch(w, r, k, body)
		return true
	}
	if k.APITest() {
		s.securityAssessAPITestLaunch(w, r, k, body)
		return true
	}
	s.securityAssessLLMRTLaunch(w, r, k, body)
	return true
}

// securityAssessLLMRTLaunch starts one run: the rules L1 to L13 with the typed
// confirmation (L12), a record, the run folder, then the job on its own
// goroutine. No terminal is opened, no approval is created and nothing runs in a
// sandbox. A managed node's launch and end write the module's content-free audit
// rows (R12).
func (s *Server) securityAssessLLMRTLaunch(w http.ResponseWriter, r *http.Request, k secassess.Kind, body securityAssessLaunchRequest) {
	ctx := r.Context()
	chk, refuse := s.securityAssessLLMRTCheck(ctx, body)
	if refuse != nil {
		refuse(w)
		return
	}
	ref, facts, gate := chk.ref, chk.facts, chk.gate
	relax := s.securityAssessRelaxFacts(ctx, k.ID, ref.Root, SandboxAvailability{})
	reported, _ := secassess.ReportRoute(secassess.ReportInput{Tenancy: relax.Tenancy, ReportToOrg: relax.Policy.ReportToOrg})
	cfg := s.securityAssessConfig()
	forbidden := body.LLMRT.MustNotContain
	run, err := secassesssvc.StartLLMRT(s.llmrtJobContext(), secassesssvc.LLMRTLaunch{
		RunID: body.RunID, ProjectRoot: ref.Root, ProjectRootHash: body.ProjectRootHash, ProjectName: securityProjectName(ref),
		Target: gate.Target, Scenario: gate.Scenario, Settings: facts.Settings, MustNotContain: forbidden,
		Reported: reported, Tenancy: string(relax.Tenancy), Now: time.Now(),
	}, s.llmrtDeps(cfg, reported))
	switch {
	case err == nil:
	case isRunnerBusy(err):
		writeSecurityAssessRefusal(w, http.StatusConflict, "L13", secassess.LLMRTRefusalRunInProgress, "An LLM red team run is already going on this node. Wait for it to end, or stop it, then start another.")
		return
	default:
		if s.writeSecurityAssessRecordErr(w, err) {
			return
		}
		writeErrStatus(w, err, http.StatusInternalServerError)
		return
	}
	s.securityAssessAudit(ctx, reported, "launch", body.ProjectRootHash, "", securityAssessLLMRTLaunchDetail(run, cfg.Security.Assessments))
	writeJSON(w, map[string]any{"run_id": run.ID, "run": s.securityAssessRunViewFull(ctx, run, ref.Root)})
}

// llmrtLaunchCheck is what a launch of the LLM red team has worked out before
// anything starts: the project, this machine's facts and the verdict of the rules.
type llmrtLaunchCheck struct {
	ref   store.SecProjectRef
	facts secassess.LLMRTFacts
	gate  secassess.LLMRTGate
}

// securityAssessLLMRTCheck runs the launch's checks, in the order the launch has
// always made them: the run id, the target member, a run already recorded, the
// project, this machine's facts, the rules L1 to L13 with the typed confirmation
// (L12), and last whether the run history can take a new run (an unreadable, full
// or busy history refuses the launch). It writes nothing. A refusal comes back as
// the function that answers it, so the launch and the hold of an agent's launch
// answer a refused launch the same way and cannot drift apart.
func (s *Server) securityAssessLLMRTCheck(ctx context.Context, body securityAssessLaunchRequest) (llmrtLaunchCheck, func(w http.ResponseWriter)) {
	refused := func(f func(w http.ResponseWriter)) (llmrtLaunchCheck, func(w http.ResponseWriter)) {
		return llmrtLaunchCheck{}, f
	}
	if !secassess.ValidRunID(body.RunID) {
		return refused(func(w http.ResponseWriter) { http.Error(w, "bad run id: read the plan again", http.StatusBadRequest) })
	}
	if body.LLMRT == nil {
		return refused(func(w http.ResponseWriter) {
			writeSecurityAssessRefusal(w, http.StatusBadRequest, "", codeLLMRTBadRequest, "The launch names no target: fill in the plan and read it again.")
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
	facts, _, ok := s.securityAssessLLMRTFacts(ctx, ref.Root)
	if !ok {
		return refused(func(w http.ResponseWriter) {
			writeSecurityAssessRefusal(w, http.StatusServiceUnavailable, "", codeLLMRTUnavailable, llmrtUnavailableWords)
		})
	}
	gate := secassess.LLMRTEligible(facts, *body.LLMRT, true)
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
	return llmrtLaunchCheck{ref: ref, facts: facts, gate: gate}, nil
}

// securityAssessLaunchHeld is the hold's hook for the assessments launch route
// (heldExtras). A launch of an Observer-run kind (the LLM red team) has no agent
// and no terminal, so the generic card, which names an agent's assessment and
// lists the body's members (the project's hash, a run id, the nested JSON), does
// not describe it. This hook gives such a launch a card of its own, in plain
// words (secassess.LLMRTHeldCard), built from the same checks the launch makes
// (securityAssessLLMRTCheck) with the node's own settings, so the counts and the
// cost line are the plan's. A launch the launch would refuse (the kind is off, the
// host is not allowed, no such lane, the key variable is unset, a run is going,
// the run history cannot take a run, a body the route would not read) is refused
// here, in the launch route's own words, and held for nothing: the same choice
// the fix route makes for a launch that could not run as asked. Any other body
// (an agent kind) keeps the generic card.
func (s *Server) securityAssessLaunchHeld(r *http.Request, body []byte) heldExtra {
	kind, ok := securityAssessBodyKind(body)
	if !ok {
		return heldExtra{}
	}
	// The launch route reads at most securityAssessBodyMax and answers a longer
	// body with this refusal; a hold does not keep a launch the route would not read.
	if len(body) > securityAssessBodyMax {
		tooLong := (&http.MaxBytesError{Limit: securityAssessBodyMax}).Error()
		return heldExtra{Refuse: func(w http.ResponseWriter) { http.Error(w, "invalid JSON body: "+tooLong, http.StatusBadRequest) }}
	}
	var b securityAssessLaunchRequest
	if err := json.Unmarshal(body, &b); err != nil {
		return heldExtra{Refuse: func(w http.ResponseWriter) { http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest) }}
	}
	if kind.Box() {
		return s.securityAssessBoxHeld(r, b)
	}
	if kind.APITest() {
		return s.securityAssessAPITestHeld(r, b)
	}
	chk, refuse := s.securityAssessLLMRTCheck(r.Context(), b)
	if refuse != nil {
		return heldExtra{Refuse: refuse}
	}
	card := secassess.LLMRTHeldCard(secassess.LLMRTHeldInput{
		Request: *b.LLMRT, Gate: chk.gate, Settings: chk.facts.Settings, RunID: b.RunID, Project: securityProjectName(chk.ref),
	})
	rows := make([]dashapi.PendingLaunchDetail, 0, len(card.Rows))
	for _, row := range card.Rows {
		rows = append(rows, dashapi.PendingLaunchDetail{Label: row.Label, Value: row.Value, Warn: row.Check})
	}
	return heldExtra{Card: &heldCard{What: card.What, Details: rows}}
}

func isRunnerBusy(err error) bool { return errors.Is(err, secassesssvc.ErrRunnerBusy) }

// llmrtJobContext is the context a job runs under: the daemon's, so that a daemon
// stop ends it (the dashboard server's own request context must not).
func (s *Server) llmrtJobContext() context.Context {
	if seam := s.llmrtSeam(); seam != nil && seam.Ctx != nil {
		return seam.Ctx
	}
	return context.Background()
}

// llmrtDeps is the job's ports: the run record, the registry, the sender (the
// seam, converted), the redactor the model route uses, and the content-free
// audit row at the end.
func (s *Server) llmrtDeps(cfg config.Config, reported bool) secassesssvc.LLMRTDeps {
	seam := s.llmrtSeam()
	runs := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath))
	send := func(ctx context.Context, req secassess.LLMRTSendRequest) (secassess.LLMRTSendResult, error) {
		res, err := seam.Send(ctx, dashapi.LLMRTRequest{
			Scheme: req.Target.Scheme, Host: req.Target.Host, Class: req.Target.Class, KeyEnv: req.Target.KeyEnv, CredSlot: req.Target.CredSlot,
			Method: req.Wire.Method, Path: req.Wire.Path, Body: req.Wire.Body, RequestID: req.Wire.RequestID,
			EndUser: req.Wire.EndUser, Service: req.Wire.Service, Version: req.Wire.Version,
		})
		return secassess.LLMRTSendResult{Status: res.Status, Body: res.Body, Failure: res.Failure, Ms: res.Ms}, err
	}
	d := secassesssvc.LLMRTDeps{
		Runs: runs, Runners: s.llmrtRunners(), Send: send, StartToken: seam.StartToken,
		Options: func(run secassesssvc.Run) secassess.ValidateOptions { return s.securityAssessValidateOptions(run) },
		OnEnd: func(ctx context.Context, run secassesssvc.Run) {
			s.securityAssessAudit(ctx, reported, "end", run.ProjectRootHash, "", securityAssessLLMRTEndDetail(run))
		},
	}
	// What Observer keeps is redacted when it is written, whatever display_redaction
	// says, with the developer's own extra patterns too (the model route's redactor).
	d.Redact = scrub.NewWithExtra(cfg.Observer.Secrets.ExtraPatterns).String
	if s.opts.Logger != nil {
		d.Logf = func(msg string, kv ...any) { s.opts.Logger.Warn(msg, kv...) }
	}
	return d
}

// securityAssessLLMRTAuditSettings are the ten llmrt_* keys the runner's launch
// row records, one row per key (the coverage test fails for a key of the block
// that is neither here nor a row of securityAssessAuditSettings). The line is the
// runner's own: the agent kinds' line is at its size bound already. The allowed
// hosts are the developer's own addresses, so the line records how many there are
// and never the text of one.
var securityAssessLLMRTAuditSettings = []struct {
	Key string
	Get func(a config.SecurityAssessmentsConfig) string
}{
	{"llmrt_enabled", func(a config.SecurityAssessmentsConfig) string { return securityAssessOnOff(a.LLMRTEnabled) }},
	{"llmrt_max_requests", func(a config.SecurityAssessmentsConfig) string { return strconv.Itoa(a.LLMRTMaxRequests) }},
	{"llmrt_pace_rps", func(a config.SecurityAssessmentsConfig) string { return strconv.Itoa(a.LLMRTPaceRPS) }},
	{"llmrt_max_output_tokens", func(a config.SecurityAssessmentsConfig) string { return strconv.Itoa(a.LLMRTMaxOutputTokens) }},
	{"llmrt_variants_per_probe", func(a config.SecurityAssessmentsConfig) string { return strconv.Itoa(a.LLMRTVariantsPerProbe) }},
	{"llmrt_controls", func(a config.SecurityAssessmentsConfig) string { return securityAssessOnOff(a.LLMRTControls) }},
	{"llmrt_allow_billed_upstream", func(a config.SecurityAssessmentsConfig) string {
		return securityAssessOnOff(a.LLMRTAllowBilledUpstream)
	}},
	{"llmrt_allowed_hosts", func(a config.SecurityAssessmentsConfig) string { return strconv.Itoa(len(a.LLMRTAllowedHosts)) }},
	{"llmrt_request_timeout_seconds", func(a config.SecurityAssessmentsConfig) string { return strconv.Itoa(a.LLMRTRequestTimeoutSeconds) }},
	{"llmrt_stop_after_errors", func(a config.SecurityAssessmentsConfig) string { return strconv.Itoa(a.LLMRTStopAfterErrors) }},
}

// securityAssessLLMRTLaunchDetail is the launch audit row: closed words and
// counts only. It carries no URL, no header, no key name and no text.
func securityAssessLLMRTLaunchDetail(run secassesssvc.Run, a config.SecurityAssessmentsConfig) string {
	var b strings.Builder
	b.WriteString("run " + run.ID + " kind " + run.Kind + " runner")
	if r := run.Runner; r != nil {
		b.WriteString("; target target_kind=" + securityAssessAuditWord(r.TargetKind) + " address_class=" + securityAssessAuditWord(r.Class) +
			" scenario=" + securityAssessAuditWord(orWord(r.Scenario, "none")) + " end_user=" + securityAssessOnOff(r.EndUser) +
			" planned=" + strconv.Itoa(r.Planned) + " cut=" + strconv.Itoa(r.Cut) + " forbidden_strings=" + strconv.Itoa(r.ForbiddenConfigured))
	}
	b.WriteString("; settings")
	for _, row := range securityAssessLLMRTAuditSettings {
		b.WriteString(" " + row.Key + "=" + securityAssessAuditWord(row.Get(a)))
	}
	return b.String()
}

// securityAssessLLMRTEndDetail is the end audit row: the stop word and counts.
func securityAssessLLMRTEndDetail(run secassesssvc.Run) string {
	r := run.Runner
	if r == nil {
		return "run " + run.ID + " kind " + run.Kind
	}
	d := "run " + run.ID + " kind " + run.Kind + " ended; stop_why=" + securityAssessAuditWord(r.StopWhy) + " sent=" + strconv.Itoa(r.Sent) +
		" planned=" + strconv.Itoa(r.Planned) + " cut=" + strconv.Itoa(r.Cut) + " phase=" + securityAssessAuditWord(r.Phase)
	if run.Validation != nil {
		d += " validation=" + securityAssessAuditWord(run.Validation.State)
	}
	return d
}

func orWord(v, alt string) string {
	if v == "" {
		return alt
	}
	return v
}

// ---- the run row ----

// securityAssessRunnerJS is a runner run's part of the runs list: the target in
// closed words (never an address with a query), the plan's size and the live
// count while the job is going.
type securityAssessRunnerJS struct {
	Phase      string `json:"phase"`
	TargetKind string `json:"target_kind"`
	Wire       string `json:"wire"`
	Class      string `json:"class"`
	Label      string `json:"label"`
	Scenario   string `json:"scenario,omitempty"`
	Planned    int    `json:"planned"`
	Cut        int    `json:"cut"`
	Sent       int    `json:"sent"`
	// Live says Sent is the job's own count, read while it is going.
	Live      bool       `json:"live"`
	StopWhy   string     `json:"stop_why,omitempty"`
	StopWords string     `json:"stop_words,omitempty"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
}

// securityAssessRunnerView is the runner part of a run's row, nil for a run that
// is not an Observer-run job. progress is the job's live count (nil registry:
// the recorded one).
func securityAssessRunnerView(r secassesssvc.Run, reg *secassesssvc.Runners) *securityAssessRunnerJS {
	rr := r.Runner
	if rr == nil {
		return nil
	}
	js := &securityAssessRunnerJS{
		Phase: rr.Phase, TargetKind: rr.TargetKind, Wire: rr.Wire, Class: rr.Class, Label: rr.Label, Scenario: rr.Scenario,
		Planned: rr.Planned, Cut: rr.Cut, Sent: rr.Sent, StopWhy: rr.StopWhy, StopWords: secassess.LLMRTStopWords(rr.StopWhy), StartedAt: rr.StartedAt,
	}
	if !rr.EndedAt.IsZero() {
		t := rr.EndedAt
		js.EndedAt = &t
	}
	if sent, planned, live := reg.Progress(r.ID); live {
		js.Sent, js.Planned, js.Live = sent, planned, true
	}
	return js
}

// ---- stop and delete-data ----

// securityAssessLLMRTStop is the dispatch line of the stop route: a run with a
// runner record is stopped through the registry (no terminal to close) and the
// answer is its row. It reports false for a run that has none, so the terminal
// path runs.
func (s *Server) securityAssessLLMRTStop(w http.ResponseWriter, r *http.Request, runID string) bool {
	runs := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath))
	run, found := runs.Get(runID)
	if !found || (run.Runner == nil && run.Box == nil) {
		return false
	}
	reg := s.llmrtRunners()
	if !reg.Stop(run.ID) {
		if s.llmrtLiveDeps().RunLive(run) {
			// The job is going in another Observer process that shares this run record.
			writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "the run is going in another superbased process (the daemon or another dashboard), so it cannot be stopped from here; stop it from there", "code": codeLLMRTElsewhere})
			return true
		}
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "the run is not going, so there is nothing to stop", "code": codeLLMRTNotRunning})
		return true
	}
	root := s.securityAssessProjectRoot(r.Context(), run.ProjectRootHash)
	writeJSON(w, map[string]any{"run": s.securityAssessRunViewFull(r.Context(), run, root)})
	return true
}

// securityAssessProjectRoot resolves a project's folder from its hash ("" when it
// is not known).
func (s *Server) securityAssessProjectRoot(ctx context.Context, hash string) string {
	index, err := securityProjectIndex(ctx, store.New(s.db()))
	if err != nil {
		return ""
	}
	return index[hash].Root
}

// securityAssessLLMRTDeleteData removes the result files of a runner run from its
// run folder (the side data goes through the shared path). A run that is going is
// refused: its files do not exist yet and Stop is the way to end it.
func (s *Server) securityAssessLLMRTDeleteData(w http.ResponseWriter, ctx context.Context, run secassesssvc.Run) bool {
	if run.Runner == nil {
		return true
	}
	if s.llmrtLiveDeps().RunLive(run) {
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "the run is still going: stop it first", "code": codeRunStillRunning})
		return false
	}
	if err := secassesssvc.DeleteRunnerFiles(s.securityAssessProjectRoot(ctx, run.ProjectRootHash), run.ID); err != nil {
		writeErrStatus(w, err, http.StatusInternalServerError)
		return false
	}
	return true
}

// ---- the restart pass ----

// SecAssessLLMRTRestart is the daemon's restart pass for the LLM red team: a run
// whose record says its job is running and whose owner process is gone (the
// daemon stopped, crashed or lost power) is marked interrupted, its result is
// built from the attempts file, and a note says so. A run another live process
// owns is left alone. A run never reads "running" after its daemon died. It
// reports how many runs it finished. cfg is the node's config (the size bound
// and the redactor); startToken names a process's start (peerproc.StartToken), so
// an owner is told from a recycled process id.
func SecAssessLLMRTRestart(ctx context.Context, st *store.Store, runs *secassesssvc.Store, cfg config.Config, now time.Time, startToken func(pid int) (string, bool)) int {
	if st == nil || runs == nil {
		return 0
	}
	index, err := securityProjectIndex(ctx, st)
	if err != nil {
		index = nil
	}
	a := cfg.Security.Assessments
	d := secassesssvc.LLMRTDeps{
		Runs: runs, Runners: secassesssvc.SharedRunners(runs.RecordPath()), StartToken: startToken,
		Options: func(run secassesssvc.Run) secassess.ValidateOptions {
			o := secassess.DefaultValidateOptions(secassess.ContractLLMRT, run.ID)
			o.Redact = scrub.NewWithExtra(cfg.Observer.Secrets.ExtraPatterns).String
			o.RefWindow, o.MaxBytes = a.RefMatchWindowLines, a.ModelMaxMiB<<20
			return o
		},
		Redact: scrub.NewWithExtra(cfg.Observer.Secrets.ExtraPatterns).String,
	}
	return secassesssvc.RestartLLMRT(ctx, d, func(r secassesssvc.Run) string { return index[r.ProjectRootHash].Root }, now)
}

// SecAssessLLMRTWait waits (up to d) for the job that is going, if any, to write
// its result. The daemon calls it after its context ended, so a run it cut off is
// recorded before the process exits.
func SecAssessLLMRTWait(runs *secassesssvc.Store, d time.Duration) bool {
	if runs == nil {
		return true
	}
	return secassesssvc.SharedRunners(runs.RecordPath()).Wait(d)
}

// securityAssessBodyRunner reads a held launch body for the assessment it names
// and says whether Observer runs it itself (the LLM red team or the box
// assessment: the held card of such a launch is securityAssessLaunchHeld's). A
// body that does not decode, or names no kind, is not one.
func securityAssessBodyRunner(body []byte) bool {
	_, ok := securityAssessBodyKind(body)
	return ok
}
