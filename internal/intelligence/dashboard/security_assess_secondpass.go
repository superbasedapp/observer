//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_assess_secondpass.go is the dashboard's half of the pen test's second
// pass: the setting's mode recorded at launch with the gate block the agent's
// self-check reads, the plan's "settings in force" line with the expected cost,
// the run page's words and the "Run a second pass" route, and the two ports the
// daemon's loop and the route share (the project folder of a run, and typing one
// line into the run's terminal). The decision is secassess.EvaluateGate and the
// orchestration is secassesssvc/secondpass.go; nothing here decides.

// securityAssessLaunchHolder keeps the launch manager the dashboard was built
// with, so the daemon's reconcile loop, which has no launch manager of its own,
// can type into the terminal of a run this dashboard started. A dashboard
// registers its manager when it launches a run and when it lists runs; a
// process with no manager registers nothing, and a second pass there is
// recorded as one Observer could not type (the run page says so and offers the
// task to paste).
type securityAssessLaunchHolder struct{ m LaunchManager }

var securityAssessLaunchRef atomic.Pointer[securityAssessLaunchHolder]

// registerSecurityAssessLaunch records the dashboard's launch manager.
func registerSecurityAssessLaunch(m LaunchManager) {
	if m != nil {
		securityAssessLaunchRef.Store(&securityAssessLaunchHolder{m: m})
	}
}

// securityAssessSendPause is how long Observer waits between the line it types
// and the Enter that sends it (a var so a test can shorten it).
var securityAssessSendPause = 300 * time.Millisecond

// errNoSecurityAssessLauncher is returned when no launch manager is known.
var errNoSecurityAssessLauncher = errors.New("no terminal launcher is known to this process")

// securityAssessSend types one line into the terminal with the handle and
// presses Enter. It takes the owner-local writer lease the way a keystroke in
// the dashboard terminal does, so a person who has the terminal open takes it
// back with their next key, and releases it when done.
func securityAssessSend(handle, line string) error {
	h := securityAssessLaunchRef.Load()
	if h == nil || h.m == nil {
		return errNoSecurityAssessLauncher
	}
	w, err := h.m.AcquireWriterLocal(handle)
	if err != nil {
		return err
	}
	defer w.Release()
	if _, err := w.Write([]byte(line)); err != nil {
		return err
	}
	time.Sleep(securityAssessSendPause)
	_, err = w.Write([]byte("\r"))
	return err
}

// securityAssessSecondPassPorts builds the second pass's ports: the project
// folder of a run (from the node's project index) and the terminal typing.
func securityAssessSecondPassPorts(st *store.Store) *secassesssvc.SecondPassPorts {
	return &secassesssvc.SecondPassPorts{
		Root: func(ctx context.Context, r secassesssvc.Run) string {
			index, err := securityProjectIndex(ctx, st)
			if err != nil {
				return ""
			}
			return index[r.ProjectRootHash].Root
		},
		Send: securityAssessSend,
	}
}

// securityAssessSecondPassMode is the mode recorded on a run at launch: the
// setting for a kind that has a second pass, "" for every other kind.
func securityAssessSecondPassMode(k secassess.Kind, cfg config.SecurityAssessmentsConfig) string {
	switch {
	case !k.SecondPass:
		return ""
	case cfg.PentestSecondPass:
		return secassess.SecondPassModeOn
	}
	return secassess.SecondPassModeOff
}

// securityAssessGateSettings is the gate block written into probe.json for a
// kind that has one: when the run started, its time box and the categories it
// was asked to cover.
func securityAssessGateSettings(k secassess.Kind, cfg config.SecurityAssessmentsConfig, minutes int, now time.Time) *secassess.GateSettings {
	if !k.SecondPass {
		return nil
	}
	return &secassess.GateSettings{
		StartedAt: now.UTC().Format(time.RFC3339), TimeBoxMinutes: minutes, Categories: secassess.CategoriesInForce(k, cfg.PTCategories),
	}
}

// securityAssessSecondPassPlanJS is the plan's second pass line: the setting, what
// it costs and where to change it. Absent for a kind with no second pass.
type securityAssessSecondPassPlanJS struct {
	// Mode is the mode the run will record: "on" or "off".
	Mode string `json:"mode"`
	// Available says the run can have one (the request helper is in force: the
	// gate reads its log). When it is false the words say why.
	Available bool `json:"available"`
	// CostTimes and CostTimesHigh are the estimated cost of a pen test that reaches
	// its bar, as a range of multiples of the one pass pen test of before the bar
	// (an estimate, and the words say so). Bar is the logged requests each test
	// category is held to for this run.
	CostTimes     int `json:"cost_times"`
	CostTimesHigh int `json:"cost_times_high"`
	Bar           int `json:"bar"`
	// Setting is the key that controls it, for the plan's link to Settings.
	Setting string `json:"setting"`
	// SpendSettings are the keys of the settings the words tell the developer to
	// lower to spend less (the request budget and the time box of this kind), so the
	// plan can link each one. Empty when the words do not say it (no request helper).
	SpendSettings []string `json:"spend_settings,omitempty"`
	Words         string   `json:"words"`
}

// securityAssessRequestBudgetKey is the setting of the most requests a pen test
// sends.
const securityAssessRequestBudgetKey = "security.assessments.pentest_request_budget"

// securityAssessSpendSettings are the settings the plan's "to spend less" words name
// for a kind, in the order the words name them: the request budget, then the kind's
// time box (from securityAssessTimeBoxKeys, never a second list).
func securityAssessSpendSettings(k secassess.Kind) []string {
	out := []string{securityAssessRequestBudgetKey}
	for _, row := range securityAssessTimeBoxKeys {
		if row.Kind == k.ID {
			out = append(out, row.Key)
		}
	}
	return out
}

// securityAssessSecondPassPlan builds the plan line for a kind and the settings
// in force.
func securityAssessSecondPassPlan(k secassess.Kind, cfg config.SecurityAssessmentsConfig, helper string, minutes int) *securityAssessSecondPassPlanJS {
	if !k.SecondPass {
		return nil
	}
	mode := securityAssessSecondPassMode(k, cfg)
	cats := len(secassess.CategoriesInForce(k, cfg.PTCategories))
	var spend []string
	if helper == secassess.HelperOn {
		spend = securityAssessSpendSettings(k)
	}
	return &securityAssessSecondPassPlanJS{
		SpendSettings: spend,
		Mode:          mode, Available: helper == secassess.HelperOn, CostTimes: secassess.SecondPassCostTimes, CostTimesHigh: secassess.SecondPassCostTimesHigh,
		Bar:     secassess.GateBar(cfg.PentestRequestBudget, minutes, cats),
		Setting: "security.assessments.pentest_second_pass",
		Words:   secassess.SecondPassPlanWords(mode == secassess.SecondPassModeOn, helper, minutes, cfg.PentestRequestBudget, cats),
	}
}

// ---- the route ----

// securityAssessSecondPassResp is the POST answer.
type securityAssessSecondPassResp struct {
	Run securityAssessRunJS `json:"run"`
	// Started says Observer typed the task into the terminal. When it did not
	// (the terminal could not be typed into) Prompt is the task to paste.
	Started bool   `json:"started"`
	Prompt  string `json:"prompt,omitempty"`
	Words   string `json:"words,omitempty"`
}

// handleSecurityAssessSecondPass serves POST /api/security/assessments/second-pass
// {run}: the developer's "Run a second pass". It starts the same second pass the
// daemon would have, on a run whose terminal is still open, whether or not the
// setting was on. Owner-local, with the confirm token like Stop.
func (s *Server) handleSecurityAssessSecondPass(w http.ResponseWriter, r *http.Request) {
	body, ok := s.securityAssessRunPost(w, r)
	if !ok {
		return
	}
	registerSecurityAssessLaunch(s.opts.LaunchManager)
	if s.opts.LaunchManager == nil || s.db() == nil {
		http.Error(w, s.noLauncherWords("second pass"), http.StatusServiceUnavailable)
		return
	}
	ctx := r.Context()
	runs := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath))
	if err := runs.Unreadable(); err != nil {
		s.writeSecurityAssessRunErr(w, err)
		return
	}
	st := store.New(s.db())
	ports := SecAssessFullPorts(st, s.securityAssessTerminal(), runs, SecAssessExtra{SecondPass: true})
	out, err := secondPassStart(ctx, runs, ports, body.Run)
	status, code, words := securityAssessSecondPassRefusal(err, out.Record)
	if status != 0 {
		writeJSONStatus(w, status, map[string]string{"error": words, "code": code})
		return
	}
	run, found := runs.Get(body.Run)
	if !found {
		http.Error(w, "unknown run", http.StatusNotFound)
		return
	}
	root := ""
	if index, ierr := securityProjectIndex(ctx, st); ierr == nil {
		root = index[run.ProjectRootHash].Root
	}
	resp := securityAssessSecondPassResp{Run: s.securityAssessRunViewFull(ctx, run, root), Started: out.Started}
	if !out.Started {
		resp.Prompt = out.Prompt
		resp.Words = "Observer could not type into the terminal. The task is below: paste it into the agent's terminal yourself."
	}
	writeJSON(w, resp)
}

// secondPassStart is the one call of the route that types a second pass into a
// run's terminal. It is a named function so the launch pin
// (launchSinkFuncs, launch_routes_pin_test.go) sees that the route starts work
// that spends model use: the route is a row of agentLaunchRoutes, so an agent's
// request for it is held for a person (a card with the cost, then a confirm) like
// a launch, whether or not the agent's tool runs the guard's hook.
func secondPassStart(ctx context.Context, runs *secassesssvc.Store, ports secassesssvc.Ports, run string) (secassesssvc.SecondPassStart, error) {
	return secassesssvc.StartSecondPass(ctx, runs, ports, run)
}

// securityAssessSecondPassHeld is the card of a second pass an agent asked for.
// It is in Observer's own words and rows: the run is read from Observer's record
// and nothing the agent wrote reaches the person who confirms, apart from the run
// id they can check. A request that names no known run is refused here and held
// for nothing. The cost line is the plan's own (secassess.SecondPassCostWords).
func (s *Server) securityAssessSecondPassHeld(r *http.Request, body []byte) heldExtra {
	refuse := func(status int, msg string) heldExtra {
		return heldExtra{Refuse: func(w http.ResponseWriter) { http.Error(w, msg, status) }}
	}
	if len(body) > securityAssessBodyMax {
		return refuse(http.StatusBadRequest, "invalid JSON body: request body too large")
	}
	var b securityAssessRunBody
	if err := json.Unmarshal(body, &b); err != nil {
		return refuse(http.StatusBadRequest, "invalid JSON body: "+err.Error())
	}
	run, _, found, err := s.securityAssessRunRoot(r.Context(), b.Run)
	switch {
	case err != nil:
		return refuse(http.StatusInternalServerError, "the run history could not be read")
	case !found:
		return refuse(http.StatusNotFound, "unknown run")
	}
	rows := []dashapi.PendingLaunchDetail{
		{Label: "What runs", Value: "No new agent. Observer types a follow-up task into the terminal of this run's own agent, aimed at the test categories the first pass left thin. The agent then sends more requests to the app it is already testing."},
		{Label: "Run", Value: run.ID},
		{Label: "Project", Value: run.ProjectName},
		{Label: "Cost", Value: secassess.SecondPassCostWords() + " A second pass also adds the cost of reading the first pass again.", Warn: true},
		{Label: "Limits", Value: "It stays inside the run's time box and request budget, so it never gets a new allowance. A run gets one second pass."},
	}
	return heldExtra{Card: &heldCard{What: "Run a second pass of a penetration test (types a task into the run's terminal and spends model use)", Details: rows}}
}

// securityAssessSecondPassRefusal maps an error of the start to a status, a
// closed code and a sentence the page shows; status 0 means no refusal (a start
// that could not type still answers 200 with the task to paste).
func securityAssessSecondPassRefusal(err error, rec secassess.SecondPass) (status int, code, words string) {
	switch {
	case err == nil, errors.Is(err, secassesssvc.ErrSecondPassCouldNotType):
		return 0, "", ""
	case errors.Is(err, secassesssvc.ErrUnknownRun):
		return http.StatusNotFound, "unknown_run", "That run is not on this machine."
	case errors.Is(err, secassesssvc.ErrSecondPassUnsupported):
		return http.StatusConflict, "no_second_pass", "Only a penetration test has a second pass."
	case errors.Is(err, secassesssvc.ErrSecondPassNotLive):
		return http.StatusConflict, "not_live", "The run's terminal is not open, so a second pass cannot be started. Start a new pen test to test more."
	case errors.Is(err, secassesssvc.ErrSecondPassAlreadyRan):
		return http.StatusConflict, "already_ran", "A second pass already ran for this run. A run gets one."
	case errors.Is(err, secassesssvc.ErrSecondPassNoFirstPass):
		return http.StatusConflict, "no_first_pass", "The agent has not written its report and assessment file yet, so there is no first pass to continue."
	case errors.Is(err, secassesssvc.ErrSecondPassNotNeeded):
		words := secassess.SecondPassWords(secassess.SecondPassView{Record: &rec}, true)
		return http.StatusConflict, "nothing_left", words
	case errors.Is(err, secassesssvc.ErrSecondPassNoPorts):
		return http.StatusServiceUnavailable, "no_launcher", "This process cannot type into a terminal."
	}
	return http.StatusInternalServerError, "second_pass_failed", err.Error()
}
