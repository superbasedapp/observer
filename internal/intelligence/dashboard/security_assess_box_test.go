//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// fakeBox is the seam of the box assessment: it answers the facts from a script and
// runs an assessment without any sandbox, so every rule, route and record of the
// dashboard side is tried with no network and no box. The row it offers is NOT a
// SandHold row: its id and label are made up, which is the point (the rules read
// what a row can do, never its name).
type fakeBox struct {
	mu    sync.Mutex
	facts dashapi.BoxFacts
	runs  []dashapi.BoxRunIn
	// run answers a run; the default plays one scan that finds one thing.
	run func(ctx context.Context, in dashapi.BoxRunIn, h dashapi.BoxRunHooks) dashapi.BoxRunOut
	// hold blocks a run until it is closed or its context ends; seen is closed once
	// a run is entered.
	hold chan struct{}
	seen chan struct{}
	once sync.Once
	// cleanups are the run ids Cleanup was asked about.
	cleanups []string
	// offered are the rows OfferProfiles was asked about and reviewOffered the
	// "row/provider" pairs OfferReviewProfile was asked about.
	offered       []string
	reviewOffered []string
	// queries are the questions the plans asked the machine.
	queries []dashapi.BoxQuery
}

func fitBoxRow() dashapi.BoxRowFact {
	return dashapi.BoxRowFact{
		ID: "zz-fake", Label: "Fake Sandbox Co", Remote: true, Exec: true, Upload: true, NetNone: true, NetReadBack: true, IsoReadBack: true,
		Connected: true, MemoryMiB: 4096, Minutes: 15,
	}
}

func newFakeBox() *fakeBox {
	f := &fakeBox{seen: make(chan struct{})}
	f.facts = dashapi.BoxFacts{
		Rows:    []dashapi.BoxRowFact{fitBoxRow()},
		Engines: map[string]dashapi.BoxEngineFact{"sast": {Available: true}},
		// The copy is small and its scope key is what the plan hands the dialog.
		ManifestCount: 3, ManifestBytes: 4096, ManifestExcluded: 1, ScopeKey: "scope-1", MinIsoRank: 4,
	}
	f.run = func(ctx context.Context, in dashapi.BoxRunIn, h dashapi.BoxRunHooks) dashapi.BoxRunOut {
		p := dashapi.BoxPosture{Network: "none", Isolation: "hw_vm", Accepted: true}
		h.Posture(p)
		h.Upload(3, 4096, 1)
		h.Start("sast")
		canary, _ := secassess.BoxCanaryFor(secassess.BoxSAST, in.Nonce)
		h.Done(dashapi.BoxStepRaw{
			Step: "sast", Ran: true, EngineOutcome: "findings", EngineCanary: true, Engine: "opengrep", Version: "1.30.1",
			Findings: []dashapi.BoxFinding{
				{Step: "sast", RuleID: "python.eval-request-input", Level: "error", Path: "app.py", Line: 3, Message: "eval of request input"},
				{Step: "sast", RuleID: "python.eval-request-input", Level: "error", Path: canary.File, Line: 5},
			},
		})
		return dashapi.BoxRunOut{Posture: &p, BoxesGone: true}
	}
	return f
}

func (f *fakeBox) seam(ctx context.Context) *dashapi.Box {
	return &dashapi.Box{
		Ctx: ctx,
		Facts: func(_ context.Context, q dashapi.BoxQuery) dashapi.BoxFacts {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.queries = append(f.queries, q)
			out := f.facts
			if q.Root == "" {
				out.ManifestCount, out.ManifestBytes, out.ManifestExcluded, out.ScopeKey = 0, 0, 0, ""
			}
			return out
		},
		Run: func(c context.Context, in dashapi.BoxRunIn, h dashapi.BoxRunHooks) dashapi.BoxRunOut {
			f.mu.Lock()
			f.runs = append(f.runs, in)
			f.mu.Unlock()
			f.once.Do(func() { close(f.seen) })
			if f.hold != nil {
				select {
				case <-f.hold:
				case <-c.Done():
					return dashapi.BoxRunOut{StopWhy: secassess.StopCancelled, BoxesGone: true}
				}
			}
			return f.run(c, in, h)
		},
		Cleanup: func(_ context.Context, id string) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.cleanups = append(f.cleanups, id)
			return nil
		},
		OfferProfiles: func(_ context.Context, row string) ([]dashapi.BoxProfileResult, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.offered = append(f.offered, row)
			return []dashapi.BoxProfileResult{{Name: secassess.BoxProfileRun, Created: true}, {Name: secassess.BoxProfileFetch, Existed: true}}, nil
		},
		OfferReviewProfile: func(_ context.Context, row, provider string) (dashapi.BoxProfileResult, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.reviewOffered = append(f.reviewOffered, row+"/"+provider)
			return dashapi.BoxProfileResult{Name: "assess-review-" + provider, Created: true}, nil
		},
	}
}

func (f *fakeBox) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.runs)
}

// boxHarness is the relax harness with the box assessment switched on (unless cfg
// turns it off), a project file the findings can cite, and a fake seam wired.
func boxHarness(t *testing.T, cfg string) (*relaxHarness, *fakeBox) {
	t.Helper()
	base := ""
	if !strings.Contains(cfg, "box_enabled ") {
		base = "box_enabled = true\n"
	}
	h := newRelaxHarness(t, base+cfg)
	if err := os.WriteFile(filepath.Join(h.root, "app.py"), []byte("a\nb\nc\nd\ne\nf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := newFakeBox()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		h.s.llmrtRunners().Wait(10 * time.Second)
	})
	h.s.opts.Box = f.seam(ctx)
	return h, f
}

func (h *relaxHarness) boxPlan(query string) securityAssessPlanJS {
	h.t.Helper()
	return h.planFor("box_assessment", query)
}

func (h *relaxHarness) boxLaunchBody(id string, box map[string]any) map[string]any {
	return map[string]any{"assessment": "box_assessment", "project_root_hash": h.hash, "run_id": id, "box": box}
}

func (h *relaxHarness) boxLaunch(id string, box map[string]any) (int, map[string]any) {
	h.t.Helper()
	h.lm.lastFreshSpec = FreshLaunchSpec{}
	w := postAssess(h.t, h.s.handleSecurityAssessLaunch, "/api/security/assessments/launch", h.boxLaunchBody(id, box), true)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (h *relaxHarness) boxWait() {
	h.t.Helper()
	if !h.s.llmrtRunners().Wait(30 * time.Second) {
		h.t.Fatal("the box job did not finish")
	}
}

func consentedBox(extra map[string]any) map[string]any {
	b := map[string]any{"consent": true, "confirm": "scope-1"}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

// With the switch at its default nothing is offered and nothing starts: no box, no
// upload, no run record. A launch that names the right consent is still refused.
func TestSecurityAssessBoxIsOffByDefault(t *testing.T) {
	h, f := boxHarness(t, "box_enabled = false\n")
	var list securityAssessListJS
	if c := getAssessJSON(t, h.s.handleSecurityAssess, "/api/security/assessments", &list); c != http.StatusOK {
		t.Fatalf("list: %d", c)
	}
	var kind *securityAssessKindJS
	for i := range list.Kinds {
		if list.Kinds[i].ID == "box_assessment" {
			kind = &list.Kinds[i]
		}
	}
	if kind == nil || !kind.Box || kind.Runner || kind.Disabled == "" || !strings.Contains(kind.Disabled, "Offer the box assessment") {
		t.Fatalf("the kind row: %+v", kind)
	}
	// The card links the reason to its fix by the closed code, so the code travels with the words (BX-9).
	if kind.DisabledCode != secassess.BoxRefusalOff {
		t.Fatalf("the kind row's refusal code = %q, want %q", kind.DisabledCode, secassess.BoxRefusalOff)
	}
	p := h.boxPlan("")
	if p.OK || p.Code != secassess.BoxRefusalOff || p.Box == nil || p.Box.Enabled || !p.Box.Available {
		t.Fatalf("plan: ok=%v code=%s box=%+v", p.OK, p.Code, p.Box)
	}
	// A plan that asks for the steps and the repository that read the most (a box made
	// from a saved profile, a repository fetch) is refused the same way.
	if p := h.boxPlan("&steps=sast,tests,review&repo_url=https://github.com/example/app&commit=" + strings.Repeat("a", 40)); p.OK || p.Code != secassess.BoxRefusalOff {
		t.Fatalf("plan with a repository: ok=%v code=%s", p.OK, p.Code)
	}
	code, body := h.boxLaunch("0123456789abcdef", consentedBox(nil))
	if code != http.StatusConflict || body["code"] != secassess.BoxRefusalOff {
		t.Fatalf("launch: %d %v", code, body)
	}
	if f.count() != 0 {
		t.Error("a run was started while the switch is off")
	}
	if _, recorded := h.runs.Get("0123456789abcdef"); recorded {
		t.Error("a refused launch left a run record")
	}
	// With the switch off nothing reads the machine: not the list, not the plan with a
	// folder and a repository, not the launch (the facts read lists the project's folder
	// and the sandbox rows' saved profiles and keys).
	f.mu.Lock()
	asked := len(f.queries)
	f.mu.Unlock()
	if asked != 0 {
		t.Errorf("the machine was read %d time(s) while the box assessment is off: %+v", asked, f.queries)
	}
}

// A dashboard with no runner wired (an omit build, a process without the seam) cannot
// plan or start a run, and says why.
func TestSecurityAssessBoxNeedsTheSeam(t *testing.T) {
	h, _ := boxHarness(t, "")
	h.s.opts.Box = nil
	p := h.boxPlan("")
	if p.OK || p.Code != codeBoxUnavailable || p.Box == nil || p.Box.Available {
		t.Fatalf("plan: %+v", p)
	}
	// The sentence names the dashboard to open and no command to type (BX-7d), in the plan and on the kind row alike.
	if p.Reason != boxUnavailableWords || strings.Contains(p.Reason, "observer start") {
		t.Fatalf("plan reason = %q", p.Reason)
	}
	var list securityAssessListJS
	if c := getAssessJSON(t, h.s.handleSecurityAssess, "/api/security/assessments", &list); c != http.StatusOK {
		t.Fatalf("list: %d", c)
	}
	for _, k := range list.Kinds {
		if k.ID == "box_assessment" && (k.Disabled != boxUnavailableWords || k.DisabledCode != codeBoxUnavailable) {
			t.Fatalf("the kind row: %q (%q)", k.Disabled, k.DisabledCode)
		}
	}
	if code, body := h.boxLaunch("0123456789abcdef", consentedBox(nil)); code != http.StatusServiceUnavailable || body["code"] != codeBoxUnavailable {
		t.Fatalf("launch: %d %v", code, body)
	}
}

// The kind is offered only when a sandbox row that can run it is set up: a row that
// lacks a capability keeps the kind disabled, in the row's own refusal words, and a
// row that has them all offers it. Which row is decided by capability, never name.
func TestSecurityAssessBoxIsOfferedOnlyWithAnEligibleRow(t *testing.T) {
	h, f := boxHarness(t, "")
	disabledOf := func() string {
		var list securityAssessListJS
		if c := getAssessJSON(t, h.s.handleSecurityAssess, "/api/security/assessments", &list); c != http.StatusOK {
			t.Fatalf("list: %d", c)
		}
		for _, k := range list.Kinds {
			if k.ID == "box_assessment" {
				return k.Disabled
			}
		}
		t.Fatal("no box kind")
		return ""
	}
	if d := disabledOf(); d != "" {
		t.Fatalf("a fit row leaves the kind disabled: %q", d)
	}
	for name, mut := range map[string]func(r *dashapi.BoxRowFact){
		"no network none":     func(r *dashapi.BoxRowFact) { r.NetNone = false },
		"no network readback": func(r *dashapi.BoxRowFact) { r.NetReadBack = false },
		"no isolation read":   func(r *dashapi.BoxRowFact) { r.IsoReadBack = false },
		"no upload":           func(r *dashapi.BoxRowFact) { r.Upload = false },
		"no exec":             func(r *dashapi.BoxRowFact) { r.Exec = false },
		"not remote":          func(r *dashapi.BoxRowFact) { r.Remote = false },
		"not connected":       func(r *dashapi.BoxRowFact) { r.Connected = false },
	} {
		t.Run(name, func(t *testing.T) {
			row := fitBoxRow()
			mut(&row)
			f.mu.Lock()
			f.facts.Rows = []dashapi.BoxRowFact{row}
			f.mu.Unlock()
			if d := disabledOf(); d == "" {
				t.Fatal("a row that lacks a capability leaves the kind offered")
			}
			p := h.boxPlan("&sandbox=zz-fake")
			if p.OK || p.Code == "" || p.Reason == "" {
				t.Fatalf("plan for the named row: ok=%v code=%s", p.OK, p.Code)
			}
			if code, body := h.boxLaunch("0123456789abcdef", consentedBox(map[string]any{"sandbox": "zz-fake"})); code != http.StatusConflict || body["code"] == "" {
				t.Fatalf("launch: %d %v", code, body)
			}
			if f.count() != 0 {
				t.Fatal("a refused row ran")
			}
		})
	}
}

func TestSecurityAssessBoxPlan(t *testing.T) {
	h, _ := boxHarness(t, "")
	p := h.boxPlan("")
	if !p.OK || p.Box == nil || !p.Kind.Box {
		t.Fatalf("plan: %+v", p)
	}
	b := p.Box
	if b.Provider != "Fake Sandbox Co" || b.Scope != "scope-1" || b.Upload.Files != 3 || b.Upload.Excluded != 1 || b.Minutes != 15 || len(b.Rows) != 1 || !b.Rows[0].Chosen {
		t.Errorf("block: %+v", b)
	}
	if len(b.Steps) != 7 || !b.Steps[0].Runs || !b.Steps[0].Selected || b.Steps[1].Selected || b.Steps[2].Selected || !b.Steps[3].Selected || !b.Steps[3].Runs {
		t.Errorf("steps: %+v", b.Steps)
	}
	text := strings.Join(b.Consent, "\n")
	for _, want := range []string{"leaves this machine", "Fake Sandbox Co", "3 files", "no network", "read back", "deleted when the run ends"} {
		if !strings.Contains(text, want) {
			t.Errorf("the consent text lacks %q:\n%s", want, text)
		}
	}
	if b.Settings.MinIsolation != "hw_vm" || b.Settings.ScanMinutes != 15 || len(b.Limits) == 0 || len(b.StopWords) == 0 {
		t.Errorf("settings %+v limits %d stop %d", b.Settings, len(b.Limits), len(b.StopWords))
	}
	// A step whose program is not on this machine is skipped, with the reason, never run.
	h2, f2 := boxHarness(t, "")
	f2.facts.Engines = map[string]dashapi.BoxEngineFact{"sast": {Available: false, Code: "box_no_engine", Reason: "Opengrep is not installed."}}
	p2 := h2.boxPlan("")
	if !p2.OK || p2.Box.Steps[0].Runs || !strings.Contains(p2.Box.Steps[0].Reason, "not installed") || !p2.Box.Steps[3].Runs {
		t.Fatalf("a missing engine: %+v", p2.Box.Steps)
	}
	// A folder that is not inside the project is refused by the rules, not read.
	if p3 := h.boxPlan("&subdir=../etc"); p3.OK || p3.Code != secassess.BoxRefusalBadSubdir {
		t.Errorf("subdir: %s", p3.Code)
	}
}

// The whole launch: the person's consent and the plan's scope key start the job, the
// seam receives the row id, the steps and the scope the person saw, the result is
// the module's own (a run row, a report, a SARIF file, an audit row), and no
// terminal and no approval is created.
func TestSecurityAssessBoxLaunch(t *testing.T) {
	h, f := boxHarness(t, "report_to_org = true\n")
	h.managed(true)
	id := "0123456789abcdef"
	code, body := h.boxLaunch(id, consentedBox(nil))
	if code != http.StatusOK || body["run_id"] != id {
		t.Fatalf("launch: %d %v", code, body)
	}
	if h.lm.lastFreshSpec.Tool != "" || h.approvals() != 0 {
		t.Errorf("a terminal was opened or an approval was created: %+v, %d", h.lm.lastFreshSpec, h.approvals())
	}
	h.boxWait()
	if f.count() != 1 {
		t.Fatalf("%d runs", f.count())
	}
	in := f.runs[0]
	if in.Row != "zz-fake" || in.ScopeKey != "scope-1" || in.MinIsoRank != 4 || in.Minutes != 15 || in.ProjectRoot != h.root || len(in.Steps) != 2 || in.Steps[0] != "sast" || in.Steps[1] != "secrets" || len(in.Nonce) != 16 {
		t.Errorf("run input: %+v", in)
	}
	row := h.runRow(id)
	if row.Kind != "box_assessment" || row.Tool != "" || row.Handle != "" || row.Box == nil || row.Runner != nil {
		t.Fatalf("run row: %+v", row)
	}
	b := row.Box
	if b.Phase != "ended" || b.Provider != "Fake Sandbox Co" || !b.BoxesGone || b.BoxLeftover || b.Findings != 1 || b.Files != 3 || b.Live || b.Posture == nil || !b.Posture.Accepted {
		t.Errorf("box part: %+v", b)
	}
	if !row.Files.Report || !row.Files.SARIF || row.State != "findings_ready" {
		t.Errorf("files %+v state %s", row.Files, row.State)
	}
	// secrets was selected but the fake never ran it: it is reported as not run.
	var sawSecrets bool
	for _, r := range b.Results {
		if r.Title == "" || r.Words == "" {
			t.Errorf("a result row has no title or words: %+v", r)
		}
		if r.Step == "secrets" && r.Status == "not_run" {
			sawSecrets = true
		}
	}
	if !sawSecrets {
		t.Errorf("results: %+v", b.Results)
	}
	if rows := h.auditRows(); rows["launch"] != 1 || rows["end"] != 1 {
		t.Errorf("audit rows = %v", rows)
	}
	for _, phase := range []string{"launch", "end"} {
		d := h.auditDetail(phase)
		for _, banned := range []string{h.root, "Fake Sandbox Co", "zz-fake", "app.py", "http://", "scope-1"} {
			if strings.Contains(d, banned) {
				t.Errorf("the %s row carries %q: %s", phase, banned, d)
			}
		}
		if !strings.Contains(d, id) || !strings.Contains(d, "box_assessment") {
			t.Errorf("the %s row does not name the run and the kind: %s", phase, d)
		}
	}
	if d := h.auditDetail("launch"); !strings.Contains(d, "box_enabled=on") || !strings.Contains(d, "box_min_isolation=hw_vm") || !strings.Contains(d, "box_steps=sast-secrets") {
		t.Errorf("launch row: %s", d)
	}
	if d := h.auditDetail("end"); !strings.Contains(d, "boxes_deleted=on") || !strings.Contains(d, "findings=1") {
		t.Errorf("end row: %s", d)
	}
	// The run id cannot be started twice.
	if code, _ := h.boxLaunch(id, consentedBox(nil)); code != http.StatusConflict {
		t.Errorf("a repeated run id: %d", code)
	}
}

// Every refusal of the launch starts nothing: no consent, a stale scope key, a row
// the person named that is not there, a limit that leaves no minutes, and a body with
// no box member.
func TestSecurityAssessBoxLaunchRefusals(t *testing.T) {
	id := "0123456789abcdef"
	cases := []struct {
		name string
		box  map[string]any
		tune func(f *fakeBox)
		code string
		want int
	}{
		{"no consent", map[string]any{"confirm": "scope-1"}, nil, secassess.BoxRefusalNeedsConsent, http.StatusConflict},
		{"stale scope", consentedBox(map[string]any{"confirm": "scope-0"}), nil, secassess.BoxRefusalStaleScope, http.StatusConflict},
		{"unknown row", consentedBox(map[string]any{"sandbox": "nope"}), nil, secassess.BoxRefusalUnknownRow, http.StatusConflict},
		{"daily limit", consentedBox(nil), func(f *fakeBox) { f.facts.Rows[0].LimitRefused = "The daily box-minute limit leaves too little." }, secassess.BoxRefusalDailyCap, http.StatusConflict},
		{"memory", consentedBox(nil), func(f *fakeBox) { f.facts.Rows[0].MemoryMiB = 512 }, secassess.BoxRefusalMemory, http.StatusConflict},
		{"upload refused", consentedBox(nil), func(f *fakeBox) { f.facts.ManifestRefused = "The folder is too large." }, secassess.BoxRefusalUpload, http.StatusConflict},
		{"bad step", consentedBox(map[string]any{"steps": []string{"bogus"}}), nil, secassess.BoxRefusalBadStep, http.StatusConflict},
		{"bad subdir", consentedBox(map[string]any{"subdir": "../x"}), nil, secassess.BoxRefusalBadSubdir, http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, f := boxHarness(t, "")
			if tc.tune != nil {
				tc.tune(f)
			}
			code, body := h.boxLaunch(id, tc.box)
			if code != tc.want || body["code"] != tc.code {
				t.Fatalf("launch: %d %v", code, body)
			}
			if f.count() != 0 {
				t.Error("a refused launch started a run")
			}
			if _, recorded := h.runs.Get(id); recorded {
				t.Error("a refused launch left a run record")
			}
		})
	}
	t.Run("no box member", func(t *testing.T) {
		h, f := boxHarness(t, "")
		w := postAssess(t, h.s.handleSecurityAssessLaunch, "/api/security/assessments/launch", map[string]any{"assessment": "box_assessment", "project_root_hash": h.hash, "run_id": id}, true)
		if w.Code != http.StatusBadRequest || f.count() != 0 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
}

// A second launch while one is going is refused, and Stop cancels the job; the box
// is the seam's to delete (the fake reports it gone) and the row says how it ended.
func TestSecurityAssessBoxStop(t *testing.T) {
	h, f := boxHarness(t, "")
	id := "0123456789abcdef"
	f.hold = make(chan struct{})
	if code, body := h.boxLaunch(id, consentedBox(nil)); code != http.StatusOK {
		t.Fatalf("launch: %d %v", code, body)
	}
	<-f.seen
	if row := h.runRow(id); row.State != "running" || row.Box == nil || !row.Box.Live || !row.CanStop {
		t.Fatalf("running row: %+v %+v", row, row.Box)
	}
	if p := h.boxPlan(""); p.OK || p.Code != secassess.BoxRefusalRunInProgress {
		t.Errorf("a plan while a run is going: ok=%v code=%s", p.OK, p.Code)
	}
	if code, body := h.boxLaunch("fedcba9876543210", consentedBox(nil)); code != http.StatusConflict || body["code"] != secassess.BoxRefusalRunInProgress {
		t.Errorf("a second launch: %d %v", code, body)
	}
	w := postAssess(t, h.s.handleSecurityAssessStop, "/api/security/assessments/stop", map[string]any{"run": id}, true)
	if w.Code != http.StatusOK {
		t.Fatalf("stop: %d %s", w.Code, w.Body)
	}
	h.boxWait()
	row := h.runRow(id)
	if row.Box == nil || row.Box.StopWhy != secassess.StopCancelled || row.Box.Phase != "ended" || row.Box.Live || !row.Box.BoxesGone || row.EndedAt == nil {
		t.Fatalf("after stop: %+v", row.Box)
	}
	// Stopping a run that is not going is refused with its own code.
	w = postAssess(t, h.s.handleSecurityAssessStop, "/api/security/assessments/stop", map[string]any{"run": id}, true)
	var out map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusConflict || out["code"] != codeLLMRTNotRunning {
		t.Fatalf("second stop: %d %s", w.Code, w.Body)
	}
	if h.lm.lastFreshSpec.Tool != "" {
		t.Error("Stop touched the terminal launcher")
	}
}

// delete-data removes the box run's result files from the run folder, and refuses
// while the job is going.
func TestSecurityAssessBoxDeleteData(t *testing.T) {
	h, f := boxHarness(t, "")
	id := "0123456789abcdef"
	f.hold = make(chan struct{})
	if code, body := h.boxLaunch(id, consentedBox(nil)); code != http.StatusOK {
		t.Fatalf("launch: %d %v", code, body)
	}
	<-f.seen
	w := postAssess(t, h.s.handleSecurityAssessDeleteData, "/api/security/assessments/delete-data", map[string]any{"run": id}, true)
	if w.Code != http.StatusConflict {
		t.Fatalf("delete while going: %d %s", w.Code, w.Body)
	}
	close(f.hold)
	h.boxWait()
	if row := h.runRow(id); !row.Files.Report {
		t.Fatalf("no report: %+v", row.Files)
	}
	w = postAssess(t, h.s.handleSecurityAssessDeleteData, "/api/security/assessments/delete-data", map[string]any{"run": id}, true)
	if w.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if row := h.runRow(id); row.Files.Report || row.Files.SARIF {
		t.Errorf("the result files are still there: %+v", row.Files)
	}
}

// An agent's launch is held, and the card says what the confirm would start: what
// leaves the machine, to whom, what is read back and when the box is deleted. The
// card is not the agent card, and a launch the rules would refuse is refused rather
// than held.
func TestSecurityAssessBoxHeldLaunch(t *testing.T) {
	row, ok := launchRouteFor(llmrtLaunchPath)
	if !ok {
		t.Fatal("the assessments launch is not a held route")
	}
	if _, ok := heldExtras[row.pattern]; !ok {
		t.Fatal("the assessments launch has no hold hook")
	}
	h, f := boxHarness(t, "")
	body := h.boxLaunchBody("0123456789abcdef", consentedBox(nil))
	rec, p := newLLMRTHold(t, h).post(body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("held = %d %s", rec.Code, rec.Body)
	}
	if f.count() != 0 {
		t.Fatal("a held launch ran")
	}
	if !strings.Contains(p.What, "Box assessment on Fake Sandbox Co") || strings.Contains(p.What, "an agent assesses") || p.Sandbox != "" {
		t.Errorf("what = %q sandbox = %q", p.What, p.Sandbox)
	}
	var text strings.Builder
	for _, d := range p.Details {
		text.WriteString(d.Label + ": " + d.Value + "\n")
	}
	for _, want := range []string{"who runs it", "leaves this machine", "Fake Sandbox Co", "3 files", "no network", "read back", "deleted when the run ends"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("the card lacks %q:\n%s", want, text.String())
		}
	}
	// A body that the launch would refuse is refused at the hold, in the launch's words.
	noConsent := h.boxLaunchBody("fedcba9876543210", map[string]any{"confirm": "scope-1"})
	rec, _ = newLLMRTHold(t, h).post(noConsent)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusConflict || out["code"] != secassess.BoxRefusalNeedsConsent {
		t.Fatalf("a launch without consent: %d %s", rec.Code, rec.Body)
	}
}

// The box_* keys are on the launch row, one per key, at the value the config held.
func TestSecurityAssessBoxAuditSettingsAreTheBlock(t *testing.T) {
	want := map[string]bool{"box_enabled": false, "box_min_isolation": false, "box_steps": false, "box_scan_minutes": false}
	for _, row := range securityAssessBoxAuditSettings {
		if _, ok := want[row.Key]; !ok {
			t.Errorf("unexpected row %s", row.Key)
		}
		want[row.Key] = true
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("no audit row for %s", k)
		}
	}
}

func TestSecurityAssessBodyRunnerNamesTheBoxKind(t *testing.T) {
	if !securityAssessBodyRunner([]byte(`{"assessment":"box_assessment","box":{"consent":true}}`)) {
		t.Error("a box body is not an Observer-run kind")
	}
	if k, ok := securityAssessBodyKind([]byte(`{"assessment":"box_assessment"}`)); !ok || !k.Box() {
		t.Errorf("kind %+v %v", k, ok)
	}
}
