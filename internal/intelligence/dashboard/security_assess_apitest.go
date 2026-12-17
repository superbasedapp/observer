//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/scrub"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessapi"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_assess_apitest.go is the API access test's part of the Security
// assessments routes (lane A5 of the security gap closure plan). The kind is
// Observer-run like the LLM red team: no agent, no terminal, no sandbox. It adds
// two routes and dispatches at one line each in the existing ones:
//
//	GET  .../plan?kind=api_access_test&project=&file=&base=&tick=&records=
//	                        the plan block "apitest": the file's operations and
//	                        what each check needs, the accounts, the limits
//	POST .../launch         the launch body's "apitest" member starts the job
//	                        (held for a person when an agent's process asks: R-168)
//	PUT/DELETE .../apitest-accounts   save, replace or remove a test account
//	GET  .../apitest-results?run=     every check of a run, with the request
//	                        pairs of the findings
//	POST .../stop and .../delete-data as for every Observer-run job
//
// The routes touch no token: the dashboard hands the value of a new account to
// the seam and drops it, and a run reaches the accounts only through the sender
// the seam builds (internal/secassessapinet behind dashapi.APITest). Nothing here
// imports the package that dials.

// The refusal codes this file adds (the file's and the base address's own codes
// come from secassessapi).
const (
	codeAPIUnavailable = "apitest_unavailable"
	codeAPIBadRequest  = "apitest_bad_request"
	codeAPIFile        = "apitest_file"
	codeAPIAccount     = "apitest_account"
	// codeAPISameToken is secassessapi.CodeSameToken (the e2e check reads both).
	codeAPISameToken = "accounts_same_token"
)

// apitestUnavailableWords is the sentence of a dashboard that has no sender.
const apitestUnavailableWords = "This dashboard cannot run an API access test: the request sender is not part of this process. Open the dashboard the Observer daemon serves."

// apitestTokensOnly is said wherever the test's reach is: tokens only.
const apitestTokensOnly = "This version takes tokens and keys only. Login forms and GraphQL are not tested yet; they come next."

// apitestSpecExts are the file endings the test reads.
var apitestSpecExts = map[string]bool{".json": true, ".yaml": true, ".yml": true}

// apitestCandidates are the conventional names of an OpenAPI file, looked for by
// name only (nothing is read to offer them).
var apitestCandidates = []string{
	"openapi.yaml", "openapi.yml", "openapi.json", "swagger.json", "swagger.yaml", "swagger.yml",
	"docs/openapi.yaml", "docs/openapi.yml", "docs/openapi.json",
	"api/openapi.yaml", "api/openapi.yml", "api/openapi.json",
	"spec/openapi.yaml", "spec/openapi.yml", "spec/openapi.json",
}

// apitestSeam returns the seam, nil when this dashboard has none.
func (s *Server) apitestSeam() *dashapi.APITest {
	a := s.opts.APITest
	if a == nil || a.NewSender == nil || a.Accounts == nil || a.SaveAccount == nil || a.ClearAccount == nil {
		return nil
	}
	return a
}

// apitestJobContext is the context a job runs under: the daemon's, so that a
// daemon stop ends it.
func (s *Server) apitestJobContext() context.Context {
	if seam := s.apitestSeam(); seam != nil && seam.Ctx != nil {
		return seam.Ctx
	}
	return context.Background()
}

// ---- reading the file and the address ----

// apitestSpecPath checks a path typed or picked for the OpenAPI file: a relative
// path of plain names under the project, ending in .json, .yaml or .yml.
func apitestSpecPath(raw string) (string, *secassessapi.Refusal) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", &secassessapi.Refusal{Code: "spec_missing", Words: "Choose the OpenAPI file of the project."}
	}
	bad := func(words string) (string, *secassessapi.Refusal) {
		return "", &secassessapi.Refusal{Code: "spec_path", Words: words}
	}
	if len(raw) > 300 || strings.ContainsAny(raw, "\x00\r\n\\") {
		return bad("The file path is not a path inside the project. Use a path such as docs/openapi.yaml.")
	}
	if strings.HasPrefix(raw, "/") || (len(raw) > 1 && raw[1] == ':') {
		return bad("Give the path of the file inside the project, not a full path (for example docs/openapi.yaml).")
	}
	clean := path.Clean(raw)
	for _, seg := range strings.Split(clean, "/") {
		if seg == ".." {
			return bad("The file must be inside the project folder.")
		}
	}
	if !apitestSpecExts[strings.ToLower(path.Ext(clean))] {
		return bad("The test reads OpenAPI files ending in .json, .yaml or .yml only.")
	}
	return clean, nil
}

// apitestReadSpec reads and parses the one OpenAPI file of a project. Every
// problem comes back as a refusal with plain words; the file's own content is
// never echoed.
func apitestReadSpec(root, rel string) (secassessapi.Spec, *secassessapi.Refusal) {
	data, err := secassesssvc.ReadSpecFile(root, rel)
	switch {
	case err == nil:
	case errors.Is(err, secassesssvc.ErrAbsent):
		return secassessapi.Spec{}, &secassessapi.Refusal{Code: "spec_absent", Words: "There is no file at that path in the project."}
	case errors.Is(err, secassesssvc.ErrTooLarge):
		return secassessapi.Spec{}, &secassessapi.Refusal{Code: secassessapi.CodeFileTooLarge, Words: "The file is over 4 MiB, so it was not read. Use a smaller OpenAPI file."}
	case errors.Is(err, secassesssvc.ErrNotRegular):
		return secassessapi.Spec{}, &secassessapi.Refusal{Code: "spec_not_file", Words: "That path is a folder or a link, not a file. Name the OpenAPI file itself."}
	default:
		return secassessapi.Spec{}, &secassessapi.Refusal{Code: "spec_unreadable", Words: "The file could not be read."}
	}
	return secassessapi.ReadSpec(data)
}

// apitestBase reads the base address and refuses one that is not the person's own
// app: not a loopback address (ParseBase), or a port Observer itself listens on
// (the seam's own ports and the proxy port this dashboard was given). The plan
// and the launch read it the same way.
func (s *Server) apitestBase(seam *dashapi.APITest, raw string) (secassessapi.Base, *secassessapi.Refusal) {
	base, ref := secassessapi.ParseBase(raw)
	if ref != nil {
		return base, ref
	}
	var own []int
	if seam != nil && seam.OwnPorts != nil {
		own = seam.OwnPorts()
	}
	if s.opts.ProxyPort > 0 {
		own = append(own, s.opts.ProxyPort)
	}
	return base, secassessapi.RefuseOwnPort(base, own)
}

// apitestRecords reads the record ids of the plan's query: a JSON object of
// operation id to the id of a record that belongs to account b. At most 500
// entries; each value is a short plain token.
func apitestRecords(raw string) map[string]string {
	out := map[string]string{}
	if raw == "" || len(raw) > 64<<10 {
		return out
	}
	var m map[string]string
	if json.Unmarshal([]byte(raw), &m) != nil {
		return out
	}
	return apitestCleanRecords(m)
}

// apitestCleanRecords keeps the usable record ids: bounded, single line, no space.
func apitestCleanRecords(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		v = strings.TrimSpace(v)
		if v == "" || len(out) >= secassessapi.MaxOperations || len(k) > 300 || len(v) > 120 || strings.ContainsAny(v, " \t\r\n/?#\\%") {
			continue
		}
		out[k] = v
	}
	return out
}

// apitestSettings are the three limits in force.
type apitestSettingsJS struct {
	MaxRequests    int `json:"max_requests"`
	TimeoutSeconds int `json:"timeout_seconds"`
	MaxBodyKiB     int `json:"max_body_kib"`
}

func apitestSettingsOf(a config.SecurityAssessmentsConfig) apitestSettingsJS {
	return apitestSettingsJS{MaxRequests: a.APIMaxRequests, TimeoutSeconds: a.APITimeoutSeconds, MaxBodyKiB: a.APIMaxBodyKiB}
}

// apitestAccountJS is one account slot as the plan shows it: never a token.
type apitestAccountJS struct {
	Slot  string `json:"slot"`
	Title string `json:"title"`
	// Need says what the slot is for, in the plan's words.
	Need   string `json:"need"`
	Saved  bool   `json:"saved"`
	Label  string `json:"label,omitempty"`
	Kind   string `json:"kind,omitempty"`
	Header string `json:"header,omitempty"`
	// Home is where the saved token is kept (secassessapi.HomeKeychain,
	// HomeFile; absent when not known). Never the token.
	Home string `json:"home,omitempty"`
}

// apitestHomeOf is where this machine keeps the tokens, as the closed value ("" for
// no seam or a store that is neither the keychain nor the file store).
func apitestHomeOf(seam *dashapi.APITest) string {
	if seam == nil || seam.Backend == nil {
		return ""
	}
	return secassessapi.HomeOf(seam.Backend())
}

// apitestSlotRows are the three slots in the order the plan lists them.
var apitestSlotRows = []struct{ slot, title, need string }{
	{secassessapi.SlotA, "Account a", "An ordinary account. It is the one that tries to read another account's record and to call admin operations."},
	{secassessapi.SlotB, "Account b", "A second ordinary account. It owns the record that account a tries to read."},
	{secassessapi.SlotAdmin, "Admin account (optional)", "An admin account, to see what an admin operation answers when it is used properly."},
}

func apitestAccountsOf(seam *dashapi.APITest, project string) []apitestAccountJS {
	saved := map[string]dashapi.APITestAccount{}
	if seam != nil && seam.Accounts != nil {
		saved = seam.Accounts(project)
	}
	out := make([]apitestAccountJS, 0, len(apitestSlotRows))
	for _, row := range apitestSlotRows {
		a, ok := saved[row.slot]
		js := apitestAccountJS{Slot: row.slot, Title: row.title, Need: row.need, Saved: ok}
		if ok {
			js.Label, js.Kind, js.Header = a.Label, a.Kind, a.Header
			js.Home = apitestHomeOf(seam)
		}
		out = append(out, js)
	}
	return out
}

// apitestAccountInputs turns the saved accounts into the core's labels. The core
// never holds a credential.
func apitestAccountInputs(seam *dashapi.APITest, project string) map[string]secassessapi.Account {
	out := map[string]secassessapi.Account{}
	if seam == nil || seam.Accounts == nil {
		return out
	}
	for slot, a := range seam.Accounts(project) {
		out[slot] = secassessapi.Account{Label: a.Label, Header: a.Header}
	}
	return out
}

// ---- the plan ----

// apitestRefusalJS is a refusal of the file or the address.
type apitestRefusalJS struct {
	Code  string `json:"code"`
	Words string `json:"words"`
}

// securityAssessAPIPlanJS is the plan's "apitest" block.
type securityAssessAPIPlanJS struct {
	// Available says this dashboard has the seam a test needs.
	Available bool `json:"available"`
	// File and Base echo what the plan was asked about; Candidates are the
	// conventional file names found in the project (by name, nothing read).
	File       string   `json:"file"`
	Base       string   `json:"base"`
	Candidates []string `json:"candidates"`
	// FileRefusal and BaseRefusal are why the file or the address cannot be used.
	FileRefusal *apitestRefusalJS `json:"file_refusal,omitempty"`
	BaseRefusal *apitestRefusalJS `json:"base_refusal,omitempty"`
	// AccountsRefusal is why the saved accounts cannot be used: accounts a and b
	// hold the same token.
	AccountsRefusal *apitestRefusalJS     `json:"accounts_refusal,omitempty"`
	Title           string                `json:"title,omitempty"`
	Version         string                `json:"version,omitempty"`
	Ops             []secassessapi.OpPlan `json:"ops"`
	OpsOver         int                   `json:"ops_over,omitempty"`
	// ChangeOps counts the operations that change data (what the tick is about).
	ChangeOps int                `json:"change_ops"`
	Tick      bool               `json:"tick"`
	Accounts  []apitestAccountJS `json:"accounts"`
	// TokenHome is where a token saved now will be kept (secassessapi.HomeKeychain
	// or HomeFile; absent when not known), so the hint under an empty token field
	// says where it will go.
	TokenHome string            `json:"token_home,omitempty"`
	Settings  apitestSettingsJS `json:"settings"`
	// Estimate is the most requests the test could send as set up now.
	Estimate int `json:"estimate"`
	// Notice is what the test does not do (tokens only).
	Notice string `json:"notice"`
	// Measures are the plain sentences about what a test measures and does not.
	Measures []string `json:"measures"`
}

// securityAssessAPITestPlan answers the plan of the kind. It writes the response
// itself.
func (s *Server) securityAssessAPITestPlan(w http.ResponseWriter, r *http.Request, out *securityAssessPlanJS, root string) {
	q := r.URL.Query()
	a := s.securityAssessConfig().Security.Assessments
	block := &securityAssessAPIPlanJS{
		File: strings.TrimSpace(q.Get("file")), Base: strings.TrimSpace(q.Get("base")), Candidates: apitestFindCandidates(root),
		Ops: []secassessapi.OpPlan{}, Accounts: apitestAccountsOf(s.apitestSeam(), q.Get("project")), Settings: apitestSettingsOf(a),
		Notice: apitestTokensOnly, Measures: apitestMeasures(),
		Tick: queryFlag(q.Get("tick")), TokenHome: apitestHomeOf(s.apitestSeam()),
	}
	out.APITest = block
	seam := s.apitestSeam()
	if seam == nil {
		out.OK, out.Code, out.Reason = false, codeAPIUnavailable, apitestUnavailableWords
		writeJSON(w, out)
		return
	}
	block.Available = true
	out.OK = true
	base, bref := s.apitestBase(seam, block.Base)
	if block.Base != "" && bref != nil {
		block.BaseRefusal = &apitestRefusalJS{Code: bref.Code, Words: bref.Words}
	}
	var spec secassessapi.Spec
	var sref *secassessapi.Refusal
	rel, pref := apitestSpecPath(block.File)
	switch {
	case block.File == "":
	case pref != nil:
		sref = pref
	default:
		block.File = rel
		spec, sref = apitestReadSpec(root, rel)
	}
	if sref != nil {
		block.FileRefusal = &apitestRefusalJS{Code: sref.Code, Words: sref.Words}
	}
	if seam.SameToken != nil && seam.SameToken(q.Get("project")) {
		block.AccountsRefusal = &apitestRefusalJS{Code: codeAPISameToken, Words: secassessapi.SameTokenWords}
	}
	switch {
	case block.File == "" || block.Base == "":
		out.OK, out.Code, out.Reason = false, codeAPIBadRequest, "Choose the OpenAPI file and give the base address of the app, such as http://127.0.0.1:8080."
	case sref != nil:
		out.OK, out.Code, out.Reason = false, sref.Code, sref.Words
	case bref != nil:
		out.OK, out.Code, out.Reason = false, bref.Code, bref.Words
	case block.AccountsRefusal != nil:
		out.OK, out.Code, out.Reason = false, block.AccountsRefusal.Code, block.AccountsRefusal.Words
	}
	if sref == nil && block.File != "" {
		block.Title, block.Version, block.OpsOver = spec.Title, spec.Version, spec.Over
		in := secassessapi.Input{
			Spec: spec, SpecPath: rel, Base: base, Accounts: apitestAccountInputs(seam, q.Get("project")),
			RecordIDs: apitestRecords(q.Get("records")), AllowChange: block.Tick, MaxRequests: a.APIMaxRequests,
			TokenHome: block.TokenHome,
		}
		block.Ops = secassessapi.PlanOps(in)
		for _, op := range spec.Ops {
			if !op.Safe() {
				block.ChangeOps++
			}
		}
		block.Estimate = secassessapi.Estimate(in)
	}
	writeJSON(w, out)
}

// queryFlag reads a query flag.
func queryFlag(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// apitestFindCandidates lists the conventional OpenAPI file names that exist in
// the project, by name. Nothing is read.
func apitestFindCandidates(root string) []string {
	out := []string{}
	if root == "" {
		return out
	}
	for _, rel := range apitestCandidates {
		if secassesssvc.RegularFileExists(root, rel) {
			out = append(out, rel)
		}
	}
	return out
}

// apitestMeasures are the kind's own short list of what the test measures and what
// it does not: the limits of a run Observer made itself (secassess.LimitsAPITest),
// from the one table the page and the exports read. They are not the agent's list:
// the test has no agent, no box and no helper log.
func apitestMeasures() []string {
	var out []string
	for _, l := range secassess.LimitsForMaker(secassess.ContractPentest, secassess.MakerOfKind(string(secassess.APIAccessTest))) {
		out = append(out, l.Text)
	}
	return out
}

// ---- the launch ----

// securityAssessAPILaunchJS is the launch body's "apitest" member. It holds no
// token: the accounts were saved through their own route.
type securityAssessAPILaunchJS struct {
	// Spec is the OpenAPI file's path in the project; Base the loopback address.
	Spec string `json:"spec"`
	Base string `json:"base"`
	// Tick is the person's tick for calls that change data.
	Tick bool `json:"tick"`
	// Records maps an operation id to the id of a record that belongs to account b.
	Records map[string]string `json:"records"`
}

// apitestLaunchCheck is what a launch has worked out before anything starts.
type apitestLaunchCheck struct {
	ref    store.SecProjectRef
	in     secassessapi.Input
	target dashapi.APITestTarget
	cfg    config.SecurityAssessmentsConfig
}

// securityAssessAPITestCheck runs the launch's checks in order: the run id, the
// member, a run already recorded, the project, the seam, the file, the address
// and whether the run history can take a new run. It writes nothing. A refusal
// comes back as the function that answers it, so the launch and the hold of an
// agent's launch answer alike.
func (s *Server) securityAssessAPITestCheck(ctx context.Context, body securityAssessLaunchRequest) (apitestLaunchCheck, func(w http.ResponseWriter)) {
	refused := func(f func(w http.ResponseWriter)) (apitestLaunchCheck, func(w http.ResponseWriter)) {
		return apitestLaunchCheck{}, f
	}
	if !secassess.ValidRunID(body.RunID) {
		return refused(func(w http.ResponseWriter) { http.Error(w, "bad run id: read the plan again", http.StatusBadRequest) })
	}
	if body.APITest == nil {
		return refused(func(w http.ResponseWriter) {
			writeSecurityAssessRefusal(w, http.StatusBadRequest, "", codeAPIBadRequest, "The launch names no file or address: fill in the plan and read it again.")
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
	seam := s.apitestSeam()
	if seam == nil {
		return refused(func(w http.ResponseWriter) {
			writeSecurityAssessRefusal(w, http.StatusServiceUnavailable, "", codeAPIUnavailable, apitestUnavailableWords)
		})
	}
	rel, pref := apitestSpecPath(body.APITest.Spec)
	var spec secassessapi.Spec
	if pref == nil {
		var sref *secassessapi.Refusal
		if spec, sref = apitestReadSpec(ref.Root, rel); sref != nil {
			pref = sref
		}
	}
	if pref != nil {
		code, words := pref.Code, pref.Words
		return refused(func(w http.ResponseWriter) { writeSecurityAssessRefusal(w, http.StatusConflict, "", code, words) })
	}
	base, bref := s.apitestBase(seam, body.APITest.Base)
	if bref != nil {
		code, words := bref.Code, bref.Words
		return refused(func(w http.ResponseWriter) { writeSecurityAssessRefusal(w, http.StatusConflict, "", code, words) })
	}
	if seam.SameToken != nil && seam.SameToken(body.ProjectRootHash) {
		return refused(func(w http.ResponseWriter) {
			writeSecurityAssessRefusal(w, http.StatusConflict, "", codeAPISameToken, secassessapi.SameTokenWords)
		})
	}
	if err := runs.CanRecord(); err != nil {
		if _, _, known := securityAssessRecordErrWords(err); known {
			return refused(func(w http.ResponseWriter) { s.writeSecurityAssessRecordErr(w, err) })
		}
	}
	cfg := s.securityAssessConfig().Security.Assessments
	in := secassessapi.Input{
		Spec: spec, SpecPath: rel, Base: base, Accounts: apitestAccountInputs(seam, body.ProjectRootHash),
		RecordIDs: apitestCleanRecords(body.APITest.Records), AllowChange: body.APITest.Tick, MaxRequests: cfg.APIMaxRequests,
		TokenHome: apitestHomeOf(seam),
	}
	target := dashapi.APITestTarget{
		Project: body.ProjectRootHash, Origin: base.Origin, Host: base.Host, Port: base.Port,
		TimeoutSeconds: cfg.APITimeoutSeconds, MaxBodyKiB: cfg.APIMaxBodyKiB,
	}
	return apitestLaunchCheck{ref: ref, in: in, target: target, cfg: cfg}, nil
}

// securityAssessAPITestLaunch starts one run: the checks, a record, the run
// folder, then the job on its own goroutine. No terminal is opened, no approval
// is created and nothing runs in a sandbox. A managed node's launch and end write
// the module's content-free audit rows.
func (s *Server) securityAssessAPITestLaunch(w http.ResponseWriter, r *http.Request, k secassess.Kind, body securityAssessLaunchRequest) {
	ctx := r.Context()
	chk, refuse := s.securityAssessAPITestCheck(ctx, body)
	if refuse != nil {
		refuse(w)
		return
	}
	seam := s.apitestSeam()
	relax := s.securityAssessRelaxFacts(ctx, k.ID, chk.ref.Root, SandboxAvailability{})
	reported, _ := secassess.ReportRoute(secassess.ReportInput{Tenancy: relax.Tenancy, ReportToOrg: relax.Policy.ReportToOrg})
	cfg := s.securityAssessConfig()
	send, closeSender := seam.NewSender(chk.target)
	deps := s.apitestDeps(cfg, reported, func(c context.Context, req secassessapi.Request) secassessapi.Answer {
		return apitestAnswerOf(send(c, dashapi.APITestRequest{Slot: req.Account, Method: req.Method, Path: req.Path, Body: req.Body}))
	}, closeSender)
	run, err := secassesssvc.StartAPITest(s.apitestJobContext(), secassesssvc.APILaunch{
		RunID: body.RunID, ProjectRoot: chk.ref.Root, ProjectRootHash: body.ProjectRootHash, ProjectName: securityProjectName(chk.ref),
		Input: chk.in, Reported: reported, Tenancy: string(relax.Tenancy), Now: time.Now(),
	}, deps)
	switch {
	case err == nil:
	case isRunnerBusy(err):
		closeSender()
		writeSecurityAssessRefusal(w, http.StatusConflict, "", codeAPIBusy, "Another assessment that Observer runs itself is already going on this node. Wait for it to end, or stop it, then start another.")
		return
	default:
		closeSender()
		if s.writeSecurityAssessRecordErr(w, err) {
			return
		}
		writeErrStatus(w, err, http.StatusInternalServerError)
		return
	}
	s.securityAssessAudit(ctx, reported, "launch", body.ProjectRootHash, "", securityAssessAPILaunchDetail(run, cfg.Security.Assessments))
	writeJSON(w, map[string]any{"run_id": run.ID, "run": s.securityAssessRunViewFull(ctx, run, chk.ref.Root)})
}

// codeAPIBusy is the refusal of a start while another Observer-run job is going.
const codeAPIBusy = "run_in_progress"

// apitestAnswerOf converts the seam's answer into the core's.
func apitestAnswerOf(a dashapi.APITestAnswer) secassessapi.Answer {
	out := secassessapi.Answer{
		Status: a.Status, Body: a.Body, BodyBytes: a.BodyBytes, Truncated: a.Truncated, MS: a.MS, Failure: a.Failure,
	}
	for _, h := range a.ReqHeaders {
		out.ReqHeaders = append(out.ReqHeaders, secassessapi.Header{N: h.N, V: h.V})
	}
	for _, h := range a.Headers {
		out.Headers = append(out.Headers, secassessapi.Header{N: h.N, V: h.V})
	}
	return out
}

// apitestDeps is the job's ports: the run record, the registry, the sender, the
// redactor and the content-free audit row at the end. closeSender releases the
// sender's connections once the job ended.
func (s *Server) apitestDeps(cfg config.Config, reported bool, send secassessapi.Sender, closeSender func()) secassesssvc.APIDeps {
	d := secassesssvc.APIDeps{
		Runs: secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)), Runners: s.llmrtRunners(), Send: send,
		Options: func(run secassesssvc.Run) secassess.ValidateOptions { return s.securityAssessValidateOptions(run) },
		OnEnd: func(ctx context.Context, run secassesssvc.Run) {
			closeSender()
			s.securityAssessAudit(ctx, reported, "end", run.ProjectRootHash, "", securityAssessLLMRTEndDetail(run))
		},
		Redact: scrub.NewWithExtra(cfg.Observer.Secrets.ExtraPatterns).String,
	}
	if seam := s.apitestSeam(); seam != nil {
		d.StartToken = seam.StartToken
	}
	if s.opts.Logger != nil {
		d.Logf = func(msg string, kv ...any) { s.opts.Logger.Warn(msg, kv...) }
	}
	return d
}

// securityAssessAPILaunchDetail is the launch audit row: closed words and counts.
// It carries no path, no address with a query, no label and no token.
func securityAssessAPILaunchDetail(run secassesssvc.Run, a config.SecurityAssessmentsConfig) string {
	var b strings.Builder
	b.WriteString("run " + run.ID + " kind " + run.Kind + " runner")
	if r := run.Runner; r != nil && r.API != nil {
		b.WriteString("; target target_kind=api address_class=" + securityAssessAuditWord(r.Class) + " ops=" + strconv.Itoa(r.API.Ops) +
			" accounts=" + strconv.Itoa(len(r.API.Accounts)) + " change_calls=" + securityAssessOnOff(r.API.AllowChange) + " planned=" + strconv.Itoa(r.Planned))
	}
	b.WriteString("; settings api_max_requests=" + strconv.Itoa(a.APIMaxRequests) + " api_timeout_seconds=" + strconv.Itoa(a.APITimeoutSeconds) +
		" api_max_body_kib=" + strconv.Itoa(a.APIMaxBodyKiB))
	return b.String()
}

// securityAssessAPITestHeld is the held card of an agent's launch of the kind: the
// same checks the launch makes, with the node's own settings, in plain words. A
// launch the launch would refuse is refused here in the launch route's own words
// and held for nothing.
func (s *Server) securityAssessAPITestHeld(r *http.Request, b securityAssessLaunchRequest) heldExtra {
	chk, refuse := s.securityAssessAPITestCheck(r.Context(), b)
	if refuse != nil {
		return heldExtra{Refuse: refuse}
	}
	plans := secassessapi.PlanOps(chk.in)
	runs, notMade := 0, 0
	for _, op := range plans {
		for _, c := range op.Checks {
			if c.Will == secassessapi.WillRun {
				runs++
			} else if c.Will == secassessapi.WillAccounts || c.Will == secassessapi.WillRecord || c.Will == secassessapi.WillUnsendable {
				notMade++
			}
		}
	}
	labels := []string{}
	for _, slot := range secassessapi.Slots() {
		if a, ok := chk.in.Accounts[slot]; ok {
			labels = append(labels, a.Label)
		}
	}
	accounts := "none saved (only the no-login check can run)"
	if len(labels) > 0 {
		accounts = strings.Join(labels, ", ") + " (tokens held " + secassessapi.HomeWhere(chk.in.TokenHome) + ")"
	}
	change := "No: calls that change data are skipped"
	if chk.in.AllowChange {
		change = "Yes: calls that change data are sent too"
	}
	rows := []dashapi.PendingLaunchDetail{
		{Label: "Project", Value: securityProjectName(chk.ref)},
		{Label: "OpenAPI file", Value: chk.in.SpecPath},
		{Label: "App address", Value: chk.in.Base.Label() + " (this machine only)"},
		{Label: "Operations", Value: strconv.Itoa(len(chk.in.Spec.Ops)) + " in the file; " + strconv.Itoa(runs) + " checks will be made, " + strconv.Itoa(notMade) + " cannot be made yet"},
		{Label: "Test accounts", Value: accounts},
		{Label: "Calls that change data", Value: change, Warn: chk.in.AllowChange},
		{Label: "Request limit", Value: strconv.Itoa(chk.cfg.APIMaxRequests) + " requests, " + strconv.Itoa(chk.cfg.APITimeoutSeconds) + " seconds each"},
		{Label: "Run", Value: b.RunID},
	}
	return heldExtra{Card: &heldCard{
		What:    "API access test: Observer itself sends requests to your app at " + chk.in.Base.Label() + " to check logins and who can read or call what (no agent runs)",
		Details: rows,
	}}
}

// ---- the accounts route ----

// apitestAccountBodyMax bounds the body: a token is at most 4 KiB, plus the rest.
const apitestAccountBodyMax = 32 << 10

// apitestAccountRequest is the accounts route's body.
type apitestAccountRequest struct {
	Project string `json:"project"`
	Slot    string `json:"slot"`
	Label   string `json:"label,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Header  string `json:"header,omitempty"`
	// Token is the value to keep (PUT only). It goes to the seam and is dropped.
	Token string `json:"token,omitempty"`
}

// apitestAccountAnswer is the route's answer: a closed word and the accounts as
// the plan shows them. It never carries a token.
type apitestAccountAnswer struct {
	Result   string             `json:"result"`
	Accounts []apitestAccountJS `json:"accounts"`
}

// handleSecurityAssessAPITestAccounts serves PUT and DELETE
// /api/security/assessments/apitest-accounts: it keeps, replaces and removes a
// test account. The value goes from the request body into the keychain through
// the seam and nowhere else: it is not logged, not audited, not returned.
func (s *Server) handleSecurityAssessAPITestAccounts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireJSONConfirm(w, r) {
		return
	}
	seam := s.apitestSeam()
	if seam == nil {
		writeSecurityAssessRefusal(w, http.StatusServiceUnavailable, "", codeAPIUnavailable, apitestUnavailableWords)
		return
	}
	var body apitestAccountRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, apitestAccountBodyMax)).Decode(&body); err != nil {
		// The decoder's own text is left out: a body that carries a token is not echoed.
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	index, err := securityProjectIndex(r.Context(), store.New(s.db()))
	if err != nil {
		writeErrStatus(w, err, http.StatusInternalServerError)
		return
	}
	if _, known := index[body.Project]; !known {
		http.Error(w, "unknown project", http.StatusNotFound)
		return
	}
	if body.Slot != secassessapi.SlotA && body.Slot != secassessapi.SlotB && body.Slot != secassessapi.SlotAdmin {
		writeSecurityAssessRefusal(w, http.StatusBadRequest, "", codeAPIAccount, "Choose which account this is: a, b or admin.")
		return
	}
	if r.Method == http.MethodDelete {
		if err := seam.ClearAccount(body.Project, body.Slot); err != nil {
			writeSecurityAssessRefusal(w, http.StatusInternalServerError, "", codeAPIAccount, "The account could not be removed.")
			return
		}
		s.recordManageAudit(r, "apitest_account_clear", "slot="+body.Slot)
		writeJSON(w, apitestAccountAnswer{Result: "cleared", Accounts: apitestAccountsOf(seam, body.Project)})
		return
	}
	if seam.AccountProblem != nil {
		if why := seam.AccountProblem(body.Label, body.Kind, body.Header, body.Token); why != "" {
			writeSecurityAssessRefusal(w, http.StatusBadRequest, "", codeAPIAccount, why)
			return
		}
	}
	acct := dashapi.APITestNewAccount{Label: body.Label, Kind: body.Kind, Header: body.Header, Token: body.Token}
	body.Token = ""
	if err := seam.SaveAccount(body.Project, body.Slot, acct); err != nil {
		writeSecurityAssessRefusal(w, http.StatusInternalServerError, "", codeAPIAccount, "The account could not be saved. Nothing was kept.")
		return
	}
	s.recordManageAudit(r, "apitest_account_save", "slot="+body.Slot+" kind="+body.Kind)
	writeJSON(w, apitestAccountAnswer{Result: "saved", Accounts: apitestAccountsOf(seam, body.Project)})
}

// ---- the results route ----

// apitestProbeIDsMax is how many extra request records one results read may ask
// for beside the findings'.
const apitestProbeIDsMax = 24

// apitestResultsJS is the results route's answer.
type apitestResultsJS struct {
	RunID string `json:"run_id"`
	// Ready says the run's results are written (a run still going has none).
	Ready     bool                  `json:"ready"`
	Base      string                `json:"base,omitempty"`
	Spec      string                `json:"spec,omitempty"`
	Ops       int                   `json:"ops,omitempty"`
	Sent      int                   `json:"sent,omitempty"`
	Stop      string                `json:"stop,omitempty"`
	StopWords string                `json:"stop_words,omitempty"`
	Results   []secassessapi.Result `json:"results"`
	// Probes are the request records the findings and the asked-for rows rest on:
	// secrets already removed, every credential header's value hidden.
	Probes []secassess.ProbeRecord `json:"probes"`
	// LogState says whether the request log could be read.
	LogState string `json:"log_state"`
	// TokenHome is where the run's tokens were kept, from the run's own record
	// (the closed home of its first account; empty when the record does not say),
	// so a request line reads "token held in an owner-only file" for a run made
	// on a machine with no keychain, whatever the machine says now.
	TokenHome string `json:"token_home,omitempty"`
}

// handleSecurityAssessAPITestResults serves GET
// /api/security/assessments/apitest-results?run=&ids=: every check of a run, with
// the request records of the findings and of any rows named in ids (comma
// separated, at most 24).
func (s *Server) handleSecurityAssessAPITestResults(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	run, root, found, err := s.securityAssessRunRoot(r.Context(), q.Get("run"))
	if err != nil {
		s.writeSecurityAssessRunErr(w, err)
		return
	}
	if !found {
		http.Error(w, "unknown run", http.StatusNotFound)
		return
	}
	if run.Kind != string(secassess.APIAccessTest) {
		writeSecurityAssessRefusal(w, http.StatusConflict, "", codeAPIBadRequest, "This is not an API access test run.")
		return
	}
	out := apitestResultsJS{RunID: run.ID, Results: []secassessapi.Result{}, Probes: []secassess.ProbeRecord{}, LogState: secassess.LogFileAbsent}
	if run.Runner != nil && run.Runner.API != nil {
		for _, a := range run.Runner.API.Accounts {
			if a.Home != "" {
				out.TokenHome = secassessapi.ValidHome(a.Home)
				break
			}
		}
	}
	side := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)).Side()
	rf, ok := secassesssvc.ReadAPIResults(side, run.ID)
	if !ok {
		writeJSON(w, out)
		return
	}
	out.Ready, out.Base, out.Spec, out.Ops, out.Sent, out.Stop = true, rf.Base, rf.Spec, rf.Ops, rf.Sent, rf.Stop
	if rf.Stop != "" {
		out.StopWords = secassessapi.StopSentence(rf.Stop)
	}
	out.Results = rf.Results
	want := map[string]bool{}
	for _, res := range rf.Results {
		if res.State == secassessapi.StateFound {
			for _, id := range res.Probes {
				want[id] = true
			}
		}
	}
	extra := 0
	for _, v := range q["ids"] {
		for _, id := range strings.Split(v, ",") {
			if id = strings.TrimSpace(id); id != "" && extra < apitestProbeIDsMax {
				want[id] = true
				extra++
			}
		}
	}
	data, rerr := secassesssvc.ReadResult(root, secassess.ResultPaths(run.ID).ProbeLog, secassess.MaxProbeLogBytes)
	switch {
	case rerr == nil:
		out.LogState = secassess.LogFileOK
		for _, rec := range secassess.ParseProbeLog(data).Records {
			if want[rec.ID] {
				out.Probes = append(out.Probes, rec)
			}
		}
	case errors.Is(rerr, secassesssvc.ErrAbsent):
		out.LogState = secassess.LogFileAbsent
	default:
		out.LogState = secassess.LogFileUnreadable
	}
	writeJSON(w, out)
}

// ---- the restart pass ----

// SecAssessAPITestRestart is the daemon's restart pass for the API access test: a
// run whose record says its job is running and whose owner process is gone is
// marked interrupted (its requests lived in the job's memory, so there is no
// result to build). It reports how many runs it ended.
func SecAssessAPITestRestart(_ context.Context, runs *secassesssvc.Store, now time.Time, startToken func(pid int) (string, bool)) int {
	if runs == nil {
		return 0
	}
	return secassesssvc.RestartAPITest(secassesssvc.APIDeps{
		Runs: runs, Runners: secassesssvc.SharedRunners(runs.RecordPath()), StartToken: startToken,
	}, now)
}
