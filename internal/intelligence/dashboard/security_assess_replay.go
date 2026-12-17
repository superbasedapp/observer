//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/scrub"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// security_assess_replay.go is the dashboard half of "Replay in a clean box"
// (lane A2):
//
//	POST /api/security/assessments/replay {run, finding}   start a replay
//	GET  /api/security/assessments/replay?run=             the run's replays
//
// A person starts every replay. The POST is a row of agentLaunchRoutes (and
// R-168's twin table): asked by a process an agent started, it is held for a
// person's confirm and never started; an agent can never confirm. Nothing
// starts a replay on its own. The replay itself (secassesssvc.ReplayJob) runs on
// a goroutine under the daemon's context, in a box with no network that the
// machine seam (dashapi.Replay) makes; this file starts no process and opens no
// socket. A replay records what happened and changes no finding: a person
// closes one afterwards from the replay's answer, through the close route
// (security_assess_close.go).

// securityAssessReplayBodyMax bounds the replay request (a run id and a
// finding id).
const securityAssessReplayBodyMax = 4 << 10

// securityAssessReplayFindingMax is the longest finding id a replay request may
// name; the model's own ids are far shorter.
const securityAssessReplayFindingMax = 64

// The refusal codes of the replay route beyond the reasons table's.
const codeReplayBadFinding = "bad_finding"

type securityAssessReplayBody struct {
	Run     string `json:"run"`
	Finding string `json:"finding"`
}

// securityAssessReplayStateJS says whether a replay can be asked for now and, if
// not, why in the reasons table's words.
type securityAssessReplayStateJS struct {
	Available bool   `json:"available"`
	Code      string `json:"code,omitempty"`
	Words     string `json:"words,omitempty"`
	// Running is the id of the replay that is running for the run now.
	Running string `json:"running,omitempty"`
}

// securityAssessReplayListJS is the GET answer.
type securityAssessReplayListJS struct {
	State   securityAssessReplayStateJS `json:"state"`
	Replays []secassess.ReplayView      `json:"replays"`
}

// replaySeam returns the machine seam, nil when this dashboard has none.
func (s *Server) replaySeam() *dashapi.Replay {
	if s.opts.Replay == nil || s.opts.Replay.Platform == nil || s.opts.Replay.Start == nil {
		return nil
	}
	return s.opts.Replay
}

// replayJobContext is the context a replay runs under: the daemon's, so that a
// daemon stop closes the record as stopped (the request's own must not end it).
func (s *Server) replayJobContext() context.Context {
	if seam := s.replaySeam(); seam != nil && seam.Ctx != nil {
		return seam.Ctx
	}
	return context.Background()
}

// securityAssessReplayBox adapts the machine seam to the service's box port,
// converting plain values only.
type securityAssessReplayBox struct{ seam *dashapi.Replay }

func replayRefusalOf(f *dashapi.ReplayFailure) *secassess.ReplayRefusal {
	if f == nil {
		return nil
	}
	return &secassess.ReplayRefusal{Code: f.Code, Detail: f.Detail}
}

// Platform reports why a clean box cannot be made here.
func (b securityAssessReplayBox) Platform(ctx context.Context) *secassess.ReplayRefusal {
	return replayRefusalOf(b.seam.Platform(ctx))
}

// Start makes the box.
func (b securityAssessReplayBox) Start(ctx context.Context, spec secassesssvc.ReplayBoxSpec) (secassesssvc.ReplayBoxSession, *secassess.ReplayRefusal) {
	ds := dashapi.ReplaySpec{
		Workspace: spec.Workspace, Argv: spec.Argv, Cwd: spec.Cwd, Prepare: spec.Prepare, Port: spec.Port,
		ReadyWait: spec.ReadyWait, CopyMaxBytes: spec.CopyMaxBytes,
	}
	for _, m := range spec.More {
		ds.More = append(ds.More, dashapi.ReplayApp{Argv: m.Argv, Cwd: m.Cwd, Prepare: m.Prepare, Port: m.Port})
	}
	box, f := b.seam.Start(ctx, ds)
	if f != nil {
		return nil, replayRefusalOf(f)
	}
	return securityAssessReplaySession{box: box}, nil
}

// securityAssessReplaySession is a running box seen through the service's port.
type securityAssessReplaySession struct{ box dashapi.ReplayBox }

func (s securityAssessReplaySession) Mode() string { return s.box.Mode }
func (s securityAssessReplaySession) ReadyMS() int { return s.box.ReadyMS }

func (s securityAssessReplaySession) Do(ctx context.Context, host string, req secassess.ReplayRequest) (secassesssvc.ReplayBoxAnswer, error) {
	headers := make([][2]string, 0, len(req.Headers))
	for _, h := range req.Headers {
		headers = append(headers, [2]string{h.Name, h.Value})
	}
	ans, err := s.box.Do(ctx, dashapi.ReplayRequest{Host: host, Port: replayOriginPort(req.Origin), Method: req.Method, Path: req.Path, Headers: headers, Body: req.Body})
	if err != nil {
		return secassesssvc.ReplayBoxAnswer{}, err
	}
	out := secassesssvc.ReplayBoxAnswer{Status: ans.Status, Body: ans.Body, BodyTruncated: ans.BodyTruncated, MS: ans.MS}
	for _, h := range ans.Headers {
		out.Headers = append(out.Headers, secassess.ProbeHeader{N: h[0], V: h[1]})
	}
	return out, nil
}

// replayOriginPort is the port of the address a request of a run of several
// names (its origin, scheme://host:port), 0 for a request that names none: the
// first address.
func replayOriginPort(origin string) int {
	if origin == "" {
		return 0
	}
	u, err := url.Parse(origin)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(u.Port())
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

func (s securityAssessReplaySession) Close() error {
	if s.box.Close == nil {
		return nil
	}
	return s.box.Close()
}

// securityAssessReplayLimits reads the two replay settings.
func (s *Server) securityAssessReplayLimits() secassesssvc.ReplayLimits {
	a := s.securityAssessConfig().Security.Assessments
	return secassesssvc.ReplayLimits{
		ReadyWait:    time.Duration(a.ReplayReadyWaitSeconds) * time.Second,
		CopyMaxBytes: int64(a.ReplayCopyMaxMiB) << 20,
	}
}

// replayState is what the button reads: the run may be replayed at all, this
// machine can make a box, and no replay of the run is running.
func (s *Server) securityAssessReplayState(ctx context.Context, run secassesssvc.Run, side *secassesssvc.SideData) securityAssessReplayStateJS {
	not := func(code, detail string) securityAssessReplayStateJS {
		return securityAssessReplayStateJS{Code: code, Words: secassess.ReplayWords(code, detail)}
	}
	if ref := secassesssvc.ReplayRunEligible(run); ref != nil {
		return not(ref.Code, ref.Detail)
	}
	seam := s.replaySeam()
	if seam == nil {
		return not(secassess.ReplayPlatformUnsupported, "")
	}
	if f := seam.Platform(ctx); f != nil {
		return not(f.Code, f.Detail)
	}
	st := securityAssessReplayStateJS{Available: true}
	for id := range secassesssvc.ReplayRunning(side, run.ID) {
		st.Running = id
	}
	return st
}

// attachReplays adds a pen test run's replays and whether a new one can be
// asked for to the model answer, display redacted like the rest of it.
func (s *Server) attachReplays(ctx context.Context, m *securityAssessModelJS, run secassesssvc.Run, side *secassesssvc.SideData, redact func(string) string) {
	if run.Contract != string(secassess.ContractPentest) {
		return
	}
	st := s.securityAssessReplayState(ctx, run, side)
	m.ReplayState = &st
	views, n := secassess.ShownReplays(secassesssvc.ReadReplays(side, run.ID), redact)
	m.Redaction.Hidden += n
	m.Replays = views
}

// replayFindingID cleans a finding id of a request: it is the model's own id,
// printable and short.
func replayFindingID(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > securityAssessReplayFindingMax || !utf8.ValidString(s) {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", false
		}
	}
	return s, true
}

// handleSecurityAssessReplay serves /api/security/assessments/replay.
func (s *Server) handleSecurityAssessReplay(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.securityAssessReplayGet(w, r)
	case http.MethodPost:
		s.securityAssessReplayPost(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// securityAssessReplayGet answers the run's replays and whether one can be
// asked for.
func (s *Server) securityAssessReplayGet(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	run, _, found, err := s.securityAssessRunRoot(ctx, r.URL.Query().Get("run"))
	if err != nil {
		s.writeSecurityAssessRunErr(w, err)
		return
	}
	if !found {
		http.Error(w, "unknown run", http.StatusNotFound)
		return
	}
	side := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)).Side()
	redact, _ := securityAssessRedactorOf(s.securityAssessConfig())
	views, _ := secassess.ShownReplays(secassesssvc.ReadReplays(side, run.ID), redact)
	if views == nil {
		views = []secassess.ReplayView{}
	}
	writeJSON(w, securityAssessReplayListJS{State: s.securityAssessReplayState(ctx, run, side), Replays: views})
}

// securityAssessReplayPost starts a replay: a person asked for it (an agent's
// request is held before it gets here), so the route checks the request, takes
// the run's one replay slot and answers 202 with the replay's id. The replay
// finishes on its own goroutine; every outcome, including a refusal, is written
// to the replay's record.
func (s *Server) securityAssessReplayPost(w http.ResponseWriter, r *http.Request) {
	if !requireJSONConfirm(w, r) {
		return
	}
	var body securityAssessReplayBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securityAssessReplayBodyMax)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	finding, ok := replayFindingID(body.Finding)
	if !ok {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "name the finding to replay by its id", "code": codeReplayBadFinding})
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
	// A refusal that holds for the run or this machine is answered here, in
	// the reasons table's words, and writes nothing: there is no replay to keep.
	seam := s.replaySeam()
	side := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)).Side()
	if st := s.securityAssessReplayState(ctx, run, side); !st.Available && st.Running == "" {
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": st.Words, "code": st.Code})
		return
	}
	redact := scrub.NewWithExtra(s.securityAssessConfig().Observer.Secrets.ExtraPatterns).String
	job, err := secassesssvc.NewReplay(side, secassesssvc.ReplayInput{
		Run: run, ProjectRoot: root, Finding: finding, Limits: s.securityAssessReplayLimits(), Redact: redact,
	})
	switch {
	case errors.Is(err, secassesssvc.ErrReplayBusy):
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": secassess.ReplayWords(secassess.ReplayAlreadyRunning, ""), "code": secassess.ReplayAlreadyRunning})
		return
	case err != nil:
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": secassess.ReplayWords(secassess.ReplayRecordFailed, ""), "code": secassess.ReplayRecordFailed})
		return
	}
	replaySpawn(s.replayJobContext(), job, securityAssessReplayBox{seam: seam})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{"replay": job.ID, "finding": finding, "state": secassess.ReplayStateRunning})
}

// replaySpawn starts the accepted replay on a goroutine of its own, under the
// daemon's context. It is the one place a replay starts something (a box with a
// copy of the app in it), which the launch-route pin names as a launch sink.
func replaySpawn(ctx context.Context, job *secassesssvc.ReplayJob, box secassesssvc.ReplayBoxer) {
	go job.Run(ctx, box)
}

// securityAssessReplayHeld is the hold of a replay an agent asked for. The card
// is in Observer's own words and rows (the run and the finding are read from
// Observer's stored copies, never from the request): nothing an agent wrote
// reaches the person who confirms, apart from the two ids they can check. A
// request that names no known run or no usable finding is refused here and held
// for nothing.
func (s *Server) securityAssessReplayHeld(r *http.Request, body []byte) heldExtra {
	refuse := func(status int, msg string) heldExtra {
		return heldExtra{Refuse: func(w http.ResponseWriter) { http.Error(w, msg, status) }}
	}
	if len(body) > securityAssessReplayBodyMax {
		return refuse(http.StatusBadRequest, "invalid JSON body: request body too large")
	}
	var b securityAssessReplayBody
	if err := json.Unmarshal(body, &b); err != nil {
		return refuse(http.StatusBadRequest, "invalid JSON body: "+err.Error())
	}
	finding, ok := replayFindingID(b.Finding)
	if !ok {
		return refuse(http.StatusBadRequest, "name the finding to replay by its id")
	}
	run, _, found, err := s.securityAssessRunRoot(r.Context(), b.Run)
	switch {
	case err != nil:
		return refuse(http.StatusInternalServerError, "the run history could not be read")
	case !found:
		return refuse(http.StatusNotFound, "unknown run")
	}
	title := ""
	side := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)).Side()
	if m, ok := secassesssvc.ReadModel(side, run.ID); ok && m.Result.PT != nil {
		for _, f := range m.Result.PT.Findings {
			if f.ID == finding {
				title = f.Title
			}
		}
	}
	finder := finding
	if title != "" {
		finder += ": " + title
	}
	rows := []dashapi.PendingLaunchDetail{
		{Label: "What runs", Value: "No agent. Observer starts a fresh copy of this project's app in a box with no network, waits until it answers, sends the finding's stored attack request and control request itself and keeps a record of both answers."},
		{Label: "Finding", Value: finder},
		{Label: "Run", Value: run.ID},
		{Label: "Project", Value: run.ProjectName},
		{Label: "Writes", Value: "Nothing in the project folder survives. The copy is thrown away when the replay ends."},
		{Label: "Changes no finding", Value: "A replay records what the app answered. Closing a finding is a separate click by a person afterwards."},
	}
	return heldExtra{Card: &heldCard{What: "Replay a security finding in a fresh box (no agent runs)", Details: rows}}
}
