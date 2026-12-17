//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// The pen test's second pass, dashboard side: the plan line with its cost, what a
// launch records, the run row's words and the Run a second pass route.

// typingWriter records what is written to a terminal.
type typingWriter struct {
	mu   *sync.Mutex
	buf  *[]string
	done *int
}

func (w typingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	*w.buf = append(*w.buf, string(p))
	return len(p), nil
}
func (typingWriter) Resize(uint16, uint16) error { return nil }
func (typingWriter) Revoked() <-chan struct{}    { return make(chan struct{}) }
func (w typingWriter) Release()                  { w.mu.Lock(); *w.done++; w.mu.Unlock() }
func (typingWriter) Holder() string              { return "local" }
func (typingWriter) RevokeIsTakeover() bool      { return false }

// typingLaunchManager is the fake launch manager with a writer that remembers.
type typingLaunchManager struct {
	*fakeLaunchManager
	mu       sync.Mutex
	written  []string
	released int
	fail     error
}

func (m *typingLaunchManager) AcquireWriterLocal(string) (LaunchWriter, error) {
	if m.fail != nil {
		return nil, m.fail
	}
	return typingWriter{mu: &m.mu, buf: &m.written, done: &m.released}, nil
}

// secondPassHarness is a relax harness whose launch manager types for real and
// whose terminals are all live.
func secondPassHarness(t *testing.T, cfg string) (*relaxHarness, *typingLaunchManager) {
	t.Helper()
	stubTools(t, secassess.ToolFacts{"python3": true})
	old := securityAssessSendPause
	securityAssessSendPause = time.Millisecond
	t.Cleanup(func() { securityAssessSendPause = old })
	h := newRelaxHarness(t, cfg)
	tm := &typingLaunchManager{fakeLaunchManager: h.lm}
	h.s.opts.LaunchManager = tm
	h.s.opts.SessionResolver = func(string) (dashapi.TerminalSessionLink, bool) {
		return dashapi.TerminalSessionLink{}, true
	}
	return h, tm
}

// launchPentest starts a pen test through the route and returns its id.
func (h *relaxHarness) launchPentest() string {
	h.t.Helper()
	id := secassesssvc.NewRunID()
	if code, body := h.launch(h.launchBody(id, nil)); code != http.StatusOK {
		h.t.Fatalf("launch: %d %v", code, body)
	}
	return id
}

// writeFirstPass writes a report and an assessment file into the run folder, as
// an agent that finished its first pass would.
func (h *relaxHarness) writeFirstPass(id string) {
	h.t.Helper()
	p := secassess.ResultPaths(id)
	for rel, body := range map[string]string{
		p.Report: "# Report\n",
		p.Model:  `{"schema":"observer.pentest.v1","run_id":"` + id + `","target":{"start":{"started":true}},"coverage":[],"findings":[]}`,
	} {
		if err := os.WriteFile(filepath.Join(h.root, filepath.FromSlash(rel)), []byte(body), 0o600); err != nil {
			h.t.Fatal(err)
		}
	}
}

func (h *relaxHarness) postSecondPass(id string, confirm bool) (int, map[string]any) {
	h.t.Helper()
	w := postAssess(h.t, h.s.handleSecurityAssessSecondPass, "/api/security/assessments/second-pass", map[string]any{"run": id}, confirm)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestSecurityAssessPlanSecondPassLine(t *testing.T) {
	cases := []struct {
		name      string
		cfg       string
		tools     secassess.ToolFacts
		mode      string
		available bool
		words     []string
	}{
		{"on by default", "", secassess.ToolFacts{"python3": true}, "on", true, []string{"Second pass: on.", "Bar: the agent's own check holds each of the 12 test categories to at least 9 logged requests", "about 108 requests or more", "about 2 to 3 times what a pen test cost before the bar was added", "an estimate from our own test runs on a sample app, not a measurement of your app", "In our own test runs on a sample app, pen tests without the bar stopped after 28 to 62 requests in all", "45 minutes", "600 requests", "never gets a new allowance", "lower the request budget or the time box in Settings", "turning the second pass off keeps the bar"}},
		{"off by the setting", "pentest_second_pass = false\n", secassess.ToolFacts{"python3": true}, "off", true, []string{"Second pass: off.", "Run a second pass", "about 2 to 3 times", "turn it on in Settings", "Bar: the agent's own check holds each of the 12 test categories"}},
		{"not available without the helper", "probe_helper = false\n", secassess.ToolFacts{"python3": true}, "on", false, []string{"not available for this run", "request helper"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubTools(t, tc.tools)
			h := newRelaxHarness(t, tc.cfg)
			p := h.plan("")
			sp := p.SecondPass
			if sp == nil || sp.Mode != tc.mode || sp.Available != tc.available || sp.CostTimes != 2 || sp.CostTimesHigh != 3 || sp.Setting != "security.assessments.pentest_second_pass" {
				t.Fatalf("second pass block = %+v", sp)
			}
			for _, w := range tc.words {
				if !strings.Contains(sp.Words, w) {
					t.Errorf("the words lack %q: %q", w, sp.Words)
				}
			}
			if strings.ContainsAny(sp.Words, "\u2013\u2014") {
				t.Errorf("a dash in %q", sp.Words)
			}
		})
	}
	// The words say to lower the request budget or the time box to spend less, so
	// the plan names both settings for a link to each (no dead end), on and off alike.
	t.Run("the plan names the settings the words tell the developer to lower", func(t *testing.T) {
		stubTools(t, secassess.ToolFacts{"python3": true})
		want := []string{"security.assessments.pentest_request_budget", "security.assessments.time_box_pentest_local_minutes"}
		for name, cfg := range map[string]string{"on": "", "off": "pentest_second_pass = false\n"} {
			sp := newRelaxHarness(t, cfg).plan("").SecondPass
			if sp == nil {
				t.Fatalf("%s: no second pass block", name)
			}
			if !slices.Equal(sp.SpendSettings, want) || !strings.Contains(sp.Words, "lower the request budget or the time box in Settings") {
				t.Fatalf("%s: spend settings %v, words %q", name, sp.SpendSettings, sp.Words)
			}
		}
		// Each is a real row of the settings inventory, not a guessed key.
		keys := map[string]bool{}
		for _, r := range config.SecuritySettings() {
			keys[r.Key] = true
		}
		for _, k := range want {
			if !keys[k] {
				t.Errorf("%s is not a setting of the inventory", k)
			}
		}
	})
	t.Run("without the request helper the plan links nothing to spend less", func(t *testing.T) {
		stubTools(t, secassess.ToolFacts{"python3": true})
		if sp := newRelaxHarness(t, "probe_helper = false\n").plan("").SecondPass; sp == nil || len(sp.SpendSettings) != 0 {
			t.Errorf("spend settings %+v", sp)
		}
	})
	t.Run("every time box row names a real setting", func(t *testing.T) {
		keys := map[string]bool{}
		for _, r := range config.SecuritySettings() {
			keys[r.Key] = true
		}
		for _, row := range securityAssessTimeBoxKeys {
			if !keys[row.Key] {
				t.Errorf("the time box row for %s names %q, which is not a setting", row.Kind, row.Key)
			}
		}
	})
	t.Run("kinds with no second pass have no line", func(t *testing.T) {
		stubTools(t, secassess.ToolFacts{"python3": true})
		h := newRelaxHarness(t, "")
		for _, kind := range []string{"threat_model", "red_team_local"} {
			q := ""
			if kind == "red_team_local" {
				q = "&target=http://localhost:3000/"
			}
			if p := h.planFor(kind, q); p.SecondPass != nil {
				t.Errorf("%s plan has a second pass block: %+v", kind, p.SecondPass)
			}
		}
	})
}

func TestSecurityAssessLaunchRecordsTheSecondPassMode(t *testing.T) {
	for name, tc := range map[string]struct{ cfg, mode string }{
		"on by default":      {"", secassess.SecondPassModeOn},
		"off by the setting": {"pentest_second_pass = false\n", secassess.SecondPassModeOff},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := secondPassHarness(t, tc.cfg)
			id := h.launchPentest()
			run, _ := h.runs.Get(id)
			if run.SecondPassMode != tc.mode || run.SecondPass != nil {
				t.Fatalf("mode %q record %+v, want %q and nothing decided", run.SecondPassMode, run.SecondPass, tc.mode)
			}
			// The gate block is written for the agent's self-check whichever way the
			// setting is: the check reads it for the completeness answer.
			budget, gate, ok := secassesssvc.ReadProbeBudget(h.root, id)
			if !ok || budget != 600 || !gate.Valid() || gate.TimeBoxMinutes != 45 {
				t.Errorf("gate block: budget %d %+v %v", budget, gate, ok)
			}
			// The run row says what will happen in words.
			js := securityAssessRunView(run, h.root)
			if js.SecondPass == nil || js.SecondPass.Mode != tc.mode || js.SecondPass.Words == "" {
				t.Fatalf("run view second pass = %+v", js.SecondPass)
			}
			if tc.mode == secassess.SecondPassModeOn && !strings.Contains(js.SecondPass.Words, "will start by itself") {
				t.Errorf("on words: %q", js.SecondPass.Words)
			}
			if tc.mode == secassess.SecondPassModeOff && !strings.Contains(js.SecondPass.Words, "off for this run") {
				t.Errorf("off words: %q", js.SecondPass.Words)
			}
		})
	}
	t.Run("a red team run records none", func(t *testing.T) {
		h, _ := secondPassHarness(t, "")
		id := secassesssvc.NewRunID()
		body := h.launchBody(id, map[string]any{"assessment": "red_team_local", "target": "http://localhost:3000/"})
		if code, out := h.launch(body); code != http.StatusOK {
			t.Skipf("a red team launch needs more in this harness: %d %v", code, out)
		}
		run, _ := h.runs.Get(id)
		if run.SecondPassMode != "" {
			t.Errorf("red team mode %q", run.SecondPassMode)
		}
		if _, gate, _ := secassesssvc.ReadProbeBudget(h.root, id); gate.Valid() {
			t.Errorf("a red team run's probe file has a gate block: %+v", gate)
		}
	})
}

func TestSecurityAssessSecondPassRoute(t *testing.T) {
	t.Run("a start types one line then Enter and writes the task", func(t *testing.T) {
		h, tm := secondPassHarness(t, "pentest_second_pass = false\n")
		id := h.launchPentest()
		// Before the agent has written anything there is no first pass to continue.
		if code, out := h.postSecondPass(id, true); code != http.StatusConflict || out["code"] != "no_first_pass" {
			t.Fatalf("before the first pass: %d %v", code, out)
		}
		h.writeFirstPass(id)
		code, out := h.postSecondPass(id, true)
		if code != http.StatusOK || out["started"] != true {
			t.Fatalf("start: %d %v", code, out)
		}
		tm.mu.Lock()
		got, released := append([]string(nil), tm.written...), tm.released
		tm.mu.Unlock()
		if len(got) != 2 || got[0] != secassess.SecondPassTypedLine(id) || got[1] != "\r" || released != 1 {
			t.Fatalf("typed %q, released %d", got, released)
		}
		task, err := readRunFile(t, h.root, secassess.ResultPaths(id).Dir+"/"+secassess.SecondPassFile)
		if err != nil || !strings.Contains(string(task), "SECOND PASS for run "+id) {
			t.Fatalf("task file: %v %q", err, task)
		}
		run, _ := h.runs.Get(id)
		if run.SecondPass == nil || run.SecondPass.State != secassess.SecondPassRan || run.SecondPass.By != secassess.SecondPassByDeveloper {
			t.Fatalf("record %+v", run.SecondPass)
		}
		resp, _ := out["run"].(map[string]any)
		sp, _ := resp["second_pass"].(map[string]any)
		if sp == nil || !strings.Contains(sp["words"].(string), "You started a second pass") {
			t.Errorf("run row second pass = %v", sp)
		}
		// A run gets one.
		if code, out := h.postSecondPass(id, true); code != http.StatusConflict || out["code"] != "already_ran" {
			t.Errorf("a second start: %d %v", code, out)
		}
	})
	t.Run("the terminal cannot be typed into: the task comes back to paste", func(t *testing.T) {
		h, tm := secondPassHarness(t, "")
		id := h.launchPentest()
		h.writeFirstPass(id)
		tm.fail = os.ErrPermission
		code, out := h.postSecondPass(id, true)
		if code != http.StatusOK || out["started"] != false || !strings.Contains(out["prompt"].(string), "SECOND PASS for run "+id) {
			t.Fatalf("%d %v", code, out)
		}
		run, _ := h.runs.Get(id)
		if run.SecondPass == nil || run.SecondPass.Why != secassess.SecondPassWhyCouldNotType {
			t.Fatalf("record %+v", run.SecondPass)
		}
	})
	t.Run("refusals", func(t *testing.T) {
		h, _ := secondPassHarness(t, "")
		id := h.launchPentest()
		h.writeFirstPass(id)
		if w := postAssess(t, h.s.handleSecurityAssessSecondPass, "/api/security/assessments/second-pass", map[string]any{"run": id}, false); w.Code != http.StatusForbidden {
			t.Errorf("without the confirm token: %d", w.Code)
		}
		if code, out := h.postSecondPass("ffffffffffffffff", true); code != http.StatusNotFound || out["code"] != "unknown_run" {
			t.Errorf("unknown run: %d %v", code, out)
		}
		h.s.opts.SessionResolver = func(string) (dashapi.TerminalSessionLink, bool) { return dashapi.TerminalSessionLink{}, false }
		if code, out := h.postSecondPass(id, true); code != http.StatusConflict || out["code"] != "not_live" {
			t.Errorf("terminal closed: %d %v", code, out)
		}
		w := httptest.NewRecorder()
		h.s.handleSecurityAssessSecondPass(w, httptest.NewRequest(http.MethodGet, "/api/security/assessments/second-pass", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET: %d", w.Code)
		}
	})
	t.Run("nothing left to test", func(t *testing.T) {
		h, _ := secondPassHarness(t, "pentest_request_budget = 200\n")
		id := h.launchPentest()
		h.writeFirstPass(id)
		// A log that has used the whole budget.
		logPath := filepath.Join(h.root, filepath.FromSlash(secassess.ResultPaths(id).ProbeLog))
		line, _ := json.Marshal(secassess.ProbeRecord{V: secassess.ProbeRecordVersion, ID: "p1", TS: "2026-12-17T10:00:00.000Z", Role: "attack", WSTG: "INPV", Method: "GET", Path: "/", ReqHeaders: []secassess.ProbeHeader{}, Sent: true, Status: 200, RespHeaders: []secassess.ProbeHeader{}, Cost: 200})
		if err := os.WriteFile(logPath, append(line, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out := h.postSecondPass(id, true)
		if code != http.StatusConflict || out["code"] != "nothing_left" || !strings.Contains(out["error"].(string), "request budget was spent") {
			t.Errorf("%d %v", code, out)
		}
	})
}

// TestSecAssessFullPortsSecondPassIsOptIn: the list's lazy pass takes no second
// pass ports (it must never type into a terminal); the daemon's loop and the
// route ask for them.
func TestSecAssessFullPortsSecondPassIsOptIn(t *testing.T) {
	h, _ := secondPassHarness(t, "")
	runs := secassesssvc.Shared(secassesssvc.Path(h.s.opts.DBPath))
	st := store.New(h.s.db())
	if p := SecAssessFullPorts(st, h.s.securityAssessTerminal(), runs, SecAssessExtra{}); p.SecondPass != nil {
		t.Error("a pass without the option has second pass ports")
	}
	if p := SecAssessFullPorts(st, h.s.securityAssessTerminal(), runs, SecAssessExtra{SecondPass: true}); p.SecondPass == nil || p.SecondPass.Send == nil || p.SecondPass.Root == nil {
		t.Errorf("a pass with the option lacks ports: %+v", p.SecondPass)
	}
}

// TestSecurityAssessSendWithoutALauncher: with no launch manager known the typing
// fails with its own error rather than panicking.
func TestSecurityAssessSendWithoutALauncher(t *testing.T) {
	old := securityAssessLaunchRef.Load()
	securityAssessLaunchRef.Store(nil)
	t.Cleanup(func() { securityAssessLaunchRef.Store(old) })
	if err := securityAssessSend("h", "x"); err == nil {
		t.Error("a send with no launcher succeeded")
	}
}
