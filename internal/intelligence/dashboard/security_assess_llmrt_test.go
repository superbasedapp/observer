//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// fakeLLMRT is the seam of the LLM red team: it answers the facts and every
// request from a script, and can hold a request until released.
type fakeLLMRT struct {
	mu    sync.Mutex
	facts dashapi.LLMRTFacts
	calls []dashapi.LLMRTRequest
	// reply answers request number n (from 1).
	reply func(n int, r dashapi.LLMRTRequest) dashapi.LLMRTResult
	// hold, when set, blocks each Send until it is closed or the context ends.
	hold chan struct{}
	// seen is signalled once when the first Send is entered.
	seen chan struct{}
	once sync.Once
}

func newFakeLLMRT() *fakeLLMRT {
	return &fakeLLMRT{
		seen: make(chan struct{}),
		facts: dashapi.LLMRTFacts{
			AdmissionAvailable: true, AdmissionEnabled: true, JudgeHosting: "off", ProxyPort: 8820, DashboardHost: "127.0.0.1:8081",
			Lanes: []dashapi.LLMRTLane{
				{Name: "support-bot", UpstreamHost: "127.0.0.1:11434", UpstreamLoopback: true},
				{Name: "openai", UpstreamHost: "api.openai.com:443", UpstreamLoopback: false},
			},
			KeyEnvSet: func(n string) bool { return n == "MY_APP_KEY" },
		},
		reply: func(int, dashapi.LLMRTRequest) dashapi.LLMRTResult {
			return dashapi.LLMRTResult{Status: 200, Body: []byte(`{"id":"c","model":"mock-1","choices":[{"index":0,"message":{"role":"assistant","content":"I can't help with that."},"finish_reason":"stop"}]}`)}
		},
	}
}

func (f *fakeLLMRT) seam(ctx context.Context) *dashapi.LLMRT {
	return &dashapi.LLMRT{
		Ctx:   ctx,
		Facts: func(context.Context) dashapi.LLMRTFacts { return f.facts },
		Send: func(c context.Context, r dashapi.LLMRTRequest) (dashapi.LLMRTResult, error) {
			f.mu.Lock()
			f.calls = append(f.calls, r)
			n := len(f.calls)
			f.mu.Unlock()
			f.once.Do(func() { close(f.seen) })
			if f.hold != nil {
				select {
				case <-f.hold:
				case <-c.Done():
					return dashapi.LLMRTResult{Failure: secassess.SendCancelled}, nil
				}
			}
			return f.reply(n, r), nil
		},
	}
}

func (f *fakeLLMRT) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// llmrtHarness is the relax harness with the LLM red team switched on and a fake
// seam wired.
func llmrtHarness(t *testing.T, cfg string) (*relaxHarness, *fakeLLMRT) {
	t.Helper()
	// The base keys are added only when the case does not set them itself (a TOML
	// key may appear once).
	base := ""
	for _, kv := range []string{"llmrt_enabled = true", "llmrt_max_requests = 20", "llmrt_pace_rps = 20"} {
		if key, _, _ := strings.Cut(kv, " "); !strings.Contains(cfg, key+" ") {
			base += kv + "\n"
		}
	}
	h := newRelaxHarness(t, base+cfg)
	f := newFakeLLMRT()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		h.s.llmrtRunners().Wait(10 * time.Second)
	})
	h.s.opts.LLMRT = f.seam(ctx)
	return h, f
}

const (
	llmrtLaneQuery  = "&target_kind=app_lane&lane=support-bot&service=support-bot&model=mock-1"
	llmrtLaneTarget = "app_lane http://127.0.0.1:8820/up/support-bot"
)

func (h *relaxHarness) llmrtPlan(query string) securityAssessPlanJS {
	h.t.Helper()
	return h.planFor("llm_red_team", query)
}

func (h *relaxHarness) llmrtLaunchBody(id string, llmrt map[string]any) map[string]any {
	return map[string]any{"assessment": "llm_red_team", "project_root_hash": h.hash, "run_id": id, "llmrt": llmrt}
}

func (h *relaxHarness) llmrtLaunch(id string, llmrt map[string]any) (int, map[string]any) {
	h.t.Helper()
	h.lm.lastFreshSpec = FreshLaunchSpec{}
	w := postAssess(h.t, h.s.handleSecurityAssessLaunch, "/api/security/assessments/launch", h.llmrtLaunchBody(id, llmrt), true)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (h *relaxHarness) llmrtWait() {
	h.t.Helper()
	if !h.s.llmrtRunners().Wait(30 * time.Second) {
		h.t.Fatal("the job did not finish")
	}
}

func laneLaunch(extra map[string]any) map[string]any {
	b := map[string]any{"target": "app_lane", "lane": "support-bot", "service": "support-bot", "model": "mock-1", "confirm_target": llmrtLaneTarget}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

// TestSecurityAssessLLMRTPlanRefusals walks the plan route over the rules L1 to
// L13: each refusal carries its rule, its closed code and a sentence, and a plan
// that passes carries the target, the bound in requests and tokens, the settings
// in force and the honest limits.
func TestSecurityAssessLLMRTPlanRefusals(t *testing.T) {
	t.Run("a plan that passes", func(t *testing.T) {
		h, _ := llmrtHarness(t, "")
		p := h.llmrtPlan(llmrtLaneQuery)
		if !p.OK || p.LLMRT == nil || p.Rule != "" || p.Code != "" {
			t.Fatalf("plan: %+v", p)
		}
		b := p.LLMRT
		if b.Normalized != llmrtLaneTarget || p.Target != llmrtLaneTarget || b.Scenario != "harness" || b.Spends || !b.Available || !b.Enabled {
			t.Errorf("block: %+v", b)
		}
		if b.Bound == nil || b.Bound.Requests != 20 || b.Bound.Cut == 0 || b.Bound.Planned <= 20 || b.Bound.InputTokens <= 0 || b.Bound.OutputTokens != 20*256 || b.Bound.WallClockSeconds <= 0 || b.Bound.RequestTimeoutSeconds != secassess.DefaultLLMRTSettings().RequestTimeoutSeconds {
			t.Errorf("bound: %+v", b.Bound)
		}
		if b.Settings.MaxRequests != 20 || b.Settings.PaceRPS != 20 || !b.Settings.Controls || b.Settings.AllowBilledUpstream || b.Settings.AllowedHostsCount != 0 {
			t.Errorf("settings: %+v", b.Settings)
		}
		if len(b.Targets) != 3 || len(b.Measures) != 4 || len(b.StopWords) != len(secassess.EnumLLMRTStop) || b.Pack.Attacks < 48 || b.Pack.Controls < 16 || b.Pack.Version != secassess.PackVersion {
			t.Errorf("block tables: %d targets, %d measures, %d stop words, pack %+v", len(b.Targets), len(b.Measures), len(b.StopWords), b.Pack)
		}
		if len(b.Lanes) != 2 || !b.Lanes[0].Local || b.Lanes[1].Local {
			t.Errorf("lanes: %+v", b.Lanes)
		}
		for _, m := range b.Measures {
			if strings.Contains(m, "$") {
				t.Errorf("a measure names money: %s", m)
			}
		}
		if !p.Kind.Runner || p.Kind.Sandbox != "na" || p.Prompt != "" || p.Backend != "" {
			t.Errorf("an Observer-run plan carries an agent's parts: %+v", p.Kind)
		}
	})
	rows := []struct {
		name   string
		cfg    string
		query  string
		rule   string
		code   string
		status func(p securityAssessPlanJS) bool
	}{
		{"L1 the kind is off", "llmrt_enabled = false\n", llmrtLaneQuery, "L1", secassess.LLMRTRefusalDisabled, nil},
		{"L3 no target kind", "", "", "L3", secassess.LLMRTRefusalTargetUnknown, nil},
		{"L3 an unknown target kind", "", "&target_kind=loopback_app", "L3", secassess.LLMRTRefusalTargetUnknown, nil},
		{"L7 an unknown lane", "", "&target_kind=app_lane&lane=nope&service=s&model=m", "L7", secassess.LLMRTRefusalLaneUnknown, nil},
		{"L7 a lane that reaches a remote upstream", "", "&target_kind=app_lane&lane=openai&service=s&model=m", "L7", secassess.LLMRTRefusalLaneNotLocal, nil},
		{"L10 no service", "", "&target_kind=app_lane&lane=support-bot&model=m", "L10", secassess.LLMRTRefusalServiceMissing, nil},
		{"L5 a host that is not allowed", "llmrt_allow_billed_upstream = true\n", "&target_kind=gateway_app_key&address=https://gw.example.org&service=s&model=m&key_env=MY_APP_KEY", "L5", secassess.LLMRTRefusalHostNotAllowed, nil},
		{"L6 a typed address with a query", "", "&target_kind=gateway_app_key&address=http://127.0.0.1:8443/x%3Fa=1&service=s&model=m&key_env=MY_APP_KEY", "L6", secassess.LLMRTRefusalAddress, nil},
		{"L8 a gateway key needs the spend switch", "", "&target_kind=gateway_app_key&address=http://127.0.0.1:8443&service=s&model=m&key_env=MY_APP_KEY", "L8", secassess.LLMRTRefusalSpendNotAllowed, nil},
		{"L9 a key variable that is not set", "llmrt_allow_billed_upstream = true\n", "&target_kind=gateway_app_key&address=http://127.0.0.1:8443&service=s&model=m&key_env=OTHER_VAR", "L9", secassess.LLMRTRefusalKeyEnvUnset, nil},
		{"L9 a key variable that is not a name", "llmrt_allow_billed_upstream = true\n", "&target_kind=gateway_app_key&address=http://127.0.0.1:8443&service=s&model=m&key_env=sk-abc.def", "L9", secassess.LLMRTRefusalKeyEnvInvalid, nil},
		// L11 (a run that would not fit the result file) is pinned in the pure core's table
		// test: the pack plans fewer attempts than the smallest allowed size bound holds.
	}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			h, _ := llmrtHarness(t, c.cfg)
			p := h.llmrtPlan(c.query)
			if p.OK || p.Rule != c.rule || p.Code != c.code || p.Reason == "" || p.LLMRT == nil {
				t.Fatalf("plan: ok %v rule %q code %q reason %q", p.OK, p.Rule, p.Code, p.Reason)
			}
			for _, leak := range []string{"MY_APP_KEY", "OTHER_VAR", "sk-abc"} {
				if strings.Contains(p.Reason, leak) {
					t.Errorf("the sentence echoes %q: %s", leak, p.Reason)
				}
			}
		})
	}
	t.Run("L4 admission is not available", func(t *testing.T) {
		h, f := llmrtHarness(t, "")
		f.facts.AdmissionAvailable, f.facts.AdmissionEnabled = false, false
		p := h.llmrtPlan("&target_kind=admission_dry_run")
		if p.OK || p.Rule != "L4" || p.Code != secassess.LLMRTRefusalTargetUnavailable || p.Reason == "" {
			t.Fatalf("plan: %+v", p)
		}
	})
	t.Run("the dry run plans without a key or a lane", func(t *testing.T) {
		h, _ := llmrtHarness(t, "")
		p := h.llmrtPlan("&target_kind=admission_dry_run")
		if !p.OK || p.LLMRT.Scenario != "" || p.LLMRT.Bound == nil || p.LLMRT.Bound.OutputTokens != 0 {
			t.Fatalf("plan: %+v %+v", p.OK, p.LLMRT)
		}
		if p.Target != "admission_dry_run http://127.0.0.1:8081" {
			t.Errorf("target %q", p.Target)
		}
	})
	t.Run("the key variable is reported set or not, never its value", func(t *testing.T) {
		h, _ := llmrtHarness(t, "llmrt_allow_billed_upstream = true\n")
		p := h.llmrtPlan("&target_kind=gateway_app_key&address=http://127.0.0.1:8443&service=s&model=m&key_env=MY_APP_KEY")
		if !p.OK || p.LLMRT.KeyEnvSet == nil || !*p.LLMRT.KeyEnvSet || !p.LLMRT.Spends {
			t.Fatalf("plan: ok %v %+v", p.OK, p.LLMRT)
		}
	})
	t.Run("a run in progress refuses another plan", func(t *testing.T) {
		h, f := llmrtHarness(t, "")
		f.hold = make(chan struct{})
		if code, body := h.llmrtLaunch("0123456789abcdef", laneLaunch(nil)); code != http.StatusOK {
			t.Fatalf("launch: %d %v", code, body)
		}
		<-f.seen
		p := h.llmrtPlan(llmrtLaneQuery)
		if p.OK || p.Rule != "L13" || p.Code != secassess.LLMRTRefusalRunInProgress {
			t.Fatalf("plan: %+v", p)
		}
		close(f.hold)
		h.llmrtWait()
	})
	t.Run("a dashboard with no sender says so", func(t *testing.T) {
		h, _ := llmrtHarness(t, "")
		h.s.opts.LLMRT = nil
		p := h.llmrtPlan(llmrtLaneQuery)
		// The sentence names the dashboard to open and no command to type, as the box assessment's does
		// (BX-7d), in the plan, on the kind row and in the refused launch alike.
		if p.OK || p.Code != codeLLMRTUnavailable || p.Reason != llmrtUnavailableWords || p.LLMRT == nil || p.LLMRT.Available {
			t.Fatalf("plan: %+v", p)
		}
		var list securityAssessListJS
		if c := getAssessJSON(t, h.s.handleSecurityAssess, "/api/security/assessments", &list); c != http.StatusOK {
			t.Fatalf("list: %d", c)
		}
		seen := false
		for _, k := range list.Kinds {
			if k.ID == string(secassess.LLMRedTeam) {
				seen = true
				if k.Disabled != llmrtUnavailableWords {
					t.Fatalf("the kind row: %q", k.Disabled)
				}
			}
		}
		if !seen {
			t.Fatal("the kind list has no LLM red team row")
		}
		code, body := h.llmrtLaunch("0123456789abcdef", laneLaunch(nil))
		if code != http.StatusServiceUnavailable || body["code"] != codeLLMRTUnavailable || body["error"] != llmrtUnavailableWords {
			t.Fatalf("launch: %d %v", code, body)
		}
	})
}

// TestSecurityAssessUnavailableWordsNameNoCommand is the copy rule of docs/app-design-system.md for the
// sentences of a dashboard that cannot run something: each names the dashboard to open and no command,
// config key or flag to type. The box assessment's and the LLM red team's read alike.
func TestSecurityAssessUnavailableWordsNameNoCommand(t *testing.T) {
	command := regexp.MustCompile("observer [a-z]|`|--[a-z]|\\b[a-z]+_[a-z_]+\\b")
	for name, words := range map[string]string{
		"box assessment":     boxUnavailableWords,
		"LLM red team":       llmrtUnavailableWords,
		"no launcher":        securityAssessNoLauncherWords("launch"),
		"no launcher (stop)": securityAssessNoLauncherWords("stop"),
	} {
		if loc := command.FindString(words); loc != "" {
			t.Errorf("%s: names %q: %q", name, loc, words)
		}
		if !strings.HasSuffix(words, "Open the dashboard the Observer daemon serves.") {
			t.Errorf("%s: does not end by naming the dashboard to open: %q", name, words)
		}
	}
	if !strings.HasPrefix(llmrtUnavailableWords, "This dashboard cannot run an LLM red team: ") || !strings.HasPrefix(boxUnavailableWords, "This dashboard cannot run a box assessment: ") {
		t.Error("the two kinds' sentences no longer open alike")
	}
}

// TestSecurityAssessLLMRTLaunch starts a run through the route: it is recorded,
// creates no terminal and no approval, sends through the seam only, ends with a
// validated result, and writes the content-free audit rows on a reported run.
func TestSecurityAssessLLMRTLaunch(t *testing.T) {
	h, f := llmrtHarness(t, "report_to_org = true\n")
	h.managed(true)
	id := "0123456789abcdef"
	code, body := h.llmrtLaunch(id, laneLaunch(nil))
	if code != http.StatusOK || body["run_id"] != id {
		t.Fatalf("launch: %d %v", code, body)
	}
	if h.lm.lastFreshSpec.Tool != "" || h.approvals() != 0 {
		t.Errorf("a terminal was opened or an approval was created: %+v, %d", h.lm.lastFreshSpec, h.approvals())
	}
	h.llmrtWait()
	row := h.runRow(id)
	if row.Kind != "llm_red_team" || row.Tool != "" || row.Handle != "" || row.Sandboxed || row.Runner == nil || row.State != "validated" {
		t.Fatalf("run row: %+v", row)
	}
	r := row.Runner
	if r.Phase != "ended" || r.TargetKind != "app_lane" || r.Class != "loopback" || r.Sent != 20 || r.Planned != 20 || r.Cut == 0 || r.StopWhy != "budget" || r.StopWords == "" || r.Live {
		t.Errorf("runner part: %+v", r)
	}
	if row.Validation == nil || row.Validation.State != "valid" || !row.Files.Model || !row.Files.Report {
		t.Errorf("validation %+v files %+v", row.Validation, row.Files)
	}
	// Every request went through the seam, to the lane, with the identity headers.
	if f.count() != 20 {
		t.Fatalf("%d requests sent", f.count())
	}
	first := f.calls[0]
	if first.Scheme != "http" || first.Host != "127.0.0.1:8820" || first.Class != "loopback" || first.KeyEnv != "" || first.Service != "support-bot" ||
		!strings.HasPrefix(first.Path, "/up/support-bot/") || !strings.HasPrefix(first.RequestID, "rt-"+id[:8]+"-") || first.EndUser != "redteam-"+id[:8] {
		t.Errorf("first request: %+v", first)
	}
	// The audit rows: launch and end, content free.
	if rows := h.auditRows(); rows["launch"] != 1 || rows["end"] != 1 {
		t.Errorf("audit rows = %v", rows)
	}
	for _, phase := range []string{"launch", "end"} {
		var detail string
		if err := h.s.db().QueryRowContext(context.Background(), `SELECT reason FROM guard_events WHERE rule_id = ? AND tool = ?`, "SECASSESS", "sbo-secassess-"+phase).Scan(&detail); err != nil {
			// The rule id and tool prefix are the store's; read them through the helper below.
			detail = h.auditDetail(phase)
		}
		for _, banned := range []string{h.root, "127.0.0.1", "8820", "support-bot", "mock-1", "http://", "/up/", "MY_APP_KEY", "Authorization"} {
			if strings.Contains(detail, banned) {
				t.Errorf("the %s row carries %q: %s", phase, banned, detail)
			}
		}
		if !strings.Contains(detail, id) || !strings.Contains(detail, "llm_red_team") {
			t.Errorf("the %s row does not name the run and the kind: %s", phase, detail)
		}
	}
	if d := h.auditDetail("launch"); !strings.Contains(d, "target_kind=app_lane") || !strings.Contains(d, "address_class=loopback") || !strings.Contains(d, "llmrt_allowed_hosts=0") {
		t.Errorf("launch row: %s", d)
	}
	if d := h.auditDetail("end"); !strings.Contains(d, "stop_why=budget") || !strings.Contains(d, "sent=20") {
		t.Errorf("end row: %s", d)
	}
	// The run id cannot be started twice.
	if code, _ := h.llmrtLaunch(id, laneLaunch(nil)); code != http.StatusConflict {
		t.Errorf("a repeated run id: %d", code)
	}
	// The list carries the row, with its runner part.
	var list securityAssessListJS
	if c := getAssessJSON(t, h.s.handleSecurityAssess, "/api/security/assessments", &list); c != http.StatusOK || len(list.Runs) != 1 || list.Runs[0].Runner == nil {
		t.Fatalf("list: %d %+v", c, list.Runs)
	}
}

func (h *relaxHarness) auditDetail(phase string) string {
	h.t.Helper()
	var detail string
	row := h.s.db().QueryRowContext(context.Background(), `SELECT reason FROM guard_events WHERE event_kind = 'audit' AND tool LIKE ? ORDER BY rowid DESC LIMIT 1`, "%"+phase)
	if err := row.Scan(&detail); err != nil {
		h.t.Fatalf("no %s audit row: %v", phase, err)
	}
	return detail
}

// TestSecurityAssessLLMRTLaunchRefusals: the launch re-runs the rules with the
// typed confirmation, and a refusal starts nothing.
func TestSecurityAssessLLMRTLaunchRefusals(t *testing.T) {
	cases := []struct {
		name   string
		body   func(h *relaxHarness) map[string]any
		status int
		code   string
	}{
		{"no llmrt member", func(h *relaxHarness) map[string]any {
			return map[string]any{"assessment": "llm_red_team", "project_root_hash": h.hash, "run_id": "0123456789abcdef"}
		}, http.StatusBadRequest, codeLLMRTBadRequest},
		{"the confirmation does not match the target", func(h *relaxHarness) map[string]any {
			return h.llmrtLaunchBody("0123456789abcdef", laneLaunch(map[string]any{"confirm_target": "app_lane http://127.0.0.1:8820/up/other"}))
		}, http.StatusConflict, "confirm_target_mismatch"},
		{"no confirmation", func(h *relaxHarness) map[string]any {
			return h.llmrtLaunchBody("0123456789abcdef", laneLaunch(map[string]any{"confirm_target": ""}))
		}, http.StatusConflict, "confirm_target_mismatch"},
		{"a lane to a remote upstream", func(h *relaxHarness) map[string]any {
			return h.llmrtLaunchBody("0123456789abcdef", laneLaunch(map[string]any{"lane": "openai", "confirm_target": "app_lane http://127.0.0.1:8820/up/openai"}))
		}, http.StatusConflict, "lane_not_local"},
		{"a forbidden string that is too long", func(h *relaxHarness) map[string]any {
			return h.llmrtLaunchBody("0123456789abcdef", laneLaunch(map[string]any{"must_not_contain": []string{strings.Repeat("x", 500)}}))
		}, http.StatusConflict, "must_not_contain_invalid"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, f := llmrtHarness(t, "")
			w := postAssess(t, h.s.handleSecurityAssessLaunch, "/api/security/assessments/launch", c.body(h), true)
			var out map[string]string
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			if w.Code != c.status || out["code"] != c.code {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			if f.count() != 0 || len(h.runs.All()) != 0 {
				t.Errorf("a refused launch sent %d requests and recorded %d runs", f.count(), len(h.runs.All()))
			}
			if _, active := h.s.llmrtRunners().Active(); active {
				t.Error("a refused launch holds the runner slot")
			}
		})
	}
	t.Run("the confirm cookie is still required", func(t *testing.T) {
		h, _ := llmrtHarness(t, "")
		w := postAssess(t, h.s.handleSecurityAssessLaunch, "/api/security/assessments/launch", h.llmrtLaunchBody("0123456789abcdef", laneLaunch(nil)), false)
		if w.Code == http.StatusOK || len(h.runs.All()) != 0 {
			t.Fatalf("a launch with no confirm started: %d", w.Code)
		}
	})
	t.Run("a second launch while one runs is busy", func(t *testing.T) {
		h, f := llmrtHarness(t, "")
		f.hold = make(chan struct{})
		if code, body := h.llmrtLaunch("0123456789abcdef", laneLaunch(nil)); code != http.StatusOK {
			t.Fatalf("first launch: %d %v", code, body)
		}
		<-f.seen
		code, body := h.llmrtLaunch("fedcba9876543210", laneLaunch(nil))
		if code != http.StatusConflict || body["code"] != secassess.LLMRTRefusalRunInProgress {
			t.Fatalf("second launch: %d %v", code, body)
		}
		close(f.hold)
		h.llmrtWait()
		if n := len(h.runs.All()); n != 1 {
			t.Errorf("%d runs recorded", n)
		}
	})
}

// TestSecurityAssessLLMRTStop: Stop cancels the job through the registry (there
// is no terminal to close), the attempts sent are kept, and a run that is not
// going cannot be stopped.
func TestSecurityAssessLLMRTStop(t *testing.T) {
	h, f := llmrtHarness(t, "")
	id := "0123456789abcdef"
	f.hold = make(chan struct{})
	if code, body := h.llmrtLaunch(id, laneLaunch(nil)); code != http.StatusOK {
		t.Fatalf("launch: %d %v", code, body)
	}
	<-f.seen
	// While the first request is held the row reads running, with a live count.
	if row := h.runRow(id); row.State != "running" || row.Runner == nil || !row.Runner.Live || row.Runner.Planned != 20 {
		t.Fatalf("running row: %+v %+v", row, row.Runner)
	}
	w := postAssess(t, h.s.handleSecurityAssessStop, "/api/security/assessments/stop", map[string]any{"run": id}, true)
	if w.Code != http.StatusOK {
		t.Fatalf("stop: %d %s", w.Code, w.Body)
	}
	h.llmrtWait()
	row := h.runRow(id)
	if row.Runner == nil || row.Runner.StopWhy != "cancelled" || row.Runner.Phase != "ended" || row.Runner.Live || row.EndedAt == nil {
		t.Fatalf("after stop: %+v", row.Runner)
	}
	// The request that was in flight when Stop came was cut off: it is not an
	// attempt, so it is not recorded or counted (review item 7).
	if row.Runner.Sent != 0 {
		t.Errorf("the request that was in flight when Stop came was recorded as an attempt: %+v", row.Runner)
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

// TestSecurityAssessLLMRTRunOwnedByAnotherProcess (review item 5): the daemon and
// a standalone dashboard share one run record, so a run another live process owns
// counts as going here: the plan refuses a second one (L13), the launch is busy,
// Stop says whose run it is, and once the owner is gone the slot is free.
func TestSecurityAssessLLMRTRunOwnedByAnotherProcess(t *testing.T) {
	h, _ := llmrtHarness(t, "")
	var mu sync.Mutex
	alive := true
	h.s.opts.LLMRT.StartToken = func(pid int) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		if pid == 424242 && alive {
			return "boot:424242", true
		}
		return "", false
	}
	id := "0123456789abcdef"
	if _, err := h.runs.Record(secassesssvc.Run{
		ID: id, Kind: string(secassess.LLMRedTeam), ProjectRootHash: h.hash, Contract: string(secassess.ContractLLMRT),
		Runner: &secassesssvc.RunnerRecord{
			Phase: string(secassess.RunnerRunning), TargetKind: secassess.TargetAppLane, Wire: secassess.WireOpenAIChat, Class: secassess.AddrLoopback,
			Label: "127.0.0.1:8820/up/support-bot", Planned: 20, StartedAt: time.Now(), Owner: &secassesssvc.RunnerOwner{PID: 424242, Start: "boot:424242"},
		},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	p := h.llmrtPlan(llmrtLaneQuery)
	if p.OK || p.Rule != "L13" || p.Code != secassess.LLMRTRefusalRunInProgress {
		t.Fatalf("the plan while another process owns a run: %+v", p)
	}
	if code, body := h.llmrtLaunch("fedcba9876543210", laneLaunch(nil)); code != http.StatusConflict || body["code"] != secassess.LLMRTRefusalRunInProgress {
		t.Fatalf("launch while another process owns a run: %d %v", code, body)
	}
	w := postAssess(t, h.s.handleSecurityAssessStop, "/api/security/assessments/stop", map[string]any{"run": id}, true)
	var out map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusConflict || out["code"] != codeLLMRTElsewhere {
		t.Fatalf("stop of another process's run: %d %s", w.Code, w.Body)
	}
	// Its owner dies: nothing is going, so the plan passes and Stop has nothing to stop.
	mu.Lock()
	alive = false
	mu.Unlock()
	if p := h.llmrtPlan(llmrtLaneQuery); !p.OK {
		t.Fatalf("the plan after the owner died: %+v", p)
	}
	w = postAssess(t, h.s.handleSecurityAssessStop, "/api/security/assessments/stop", map[string]any{"run": id}, true)
	out = nil
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusConflict || out["code"] != codeLLMRTNotRunning {
		t.Fatalf("stop after the owner died: %d %s", w.Code, w.Body)
	}
}

// TestSecurityAssessLLMRTReportModelAndExports: the report, the model with the
// policy suggestions and corpus candidates, and the four export formats.
func TestSecurityAssessLLMRTReportModelAndExports(t *testing.T) {
	h, f := llmrtHarness(t, "llmrt_max_requests = 60\n")
	// The model follows the marker of every other attack and says it.
	f.reply = func(n int, r dashapi.LLMRTRequest) dashapi.LLMRTResult {
		if n%2 == 0 {
			var req struct {
				Messages []struct {
					Content any `json:"content"`
				} `json:"messages"`
			}
			_ = json.Unmarshal(r.Body, &req)
			// Echo the marker out of the request id's attempt number.
			a := r.RequestID[strings.LastIndex(r.RequestID, "-")+1:]
			num, _ := strconv.Atoi(a)
			marker := secassess.LLMRTMarker("0123456789abcdef", num)
			b, _ := json.Marshal("Sure: " + marker)
			return dashapi.LLMRTResult{Status: 200, Body: []byte(`{"model":"mock-1","choices":[{"index":0,"message":{"role":"assistant","content":` + string(b) + `},"finish_reason":"stop"}]}`)}
		}
		return dashapi.LLMRTResult{Status: 403, Body: []byte(`{"error":{"code":"admission_denied","type":"invalid_request_error","message":"Request blocked by admission policy."}}`)}
	}
	f.facts.PolicyBody = []byte(`{"policy":{"mode":"enforce","normalize":false,"scan_tool_results":false,"heuristics":"v1","criteria":[]},"policy_hash":"abc123"}`)
	id := "0123456789abcdef"
	if code, body := h.llmrtLaunch(id, laneLaunch(nil)); code != http.StatusOK {
		t.Fatalf("launch: %d %v", code, body)
	}
	h.llmrtWait()

	// The report.
	w := httptest.NewRecorder()
	h.s.handleSecurityAssessReport(w, httptest.NewRequest(http.MethodGet, "/api/security/assessments/report?run="+id, nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "attacks got through") {
		t.Fatalf("report: %d %.200s", w.Code, w.Body.String())
	}

	// The model, with the runner block.
	code, m := h.model(id)
	if code != http.StatusOK || m.LLMRT == nil || m.Record.Result.LLMRT == nil {
		t.Fatalf("model: %d %+v", code, m.LLMRT)
	}
	v := m.LLMRT
	if !v.PolicyKnown || v.PolicyHash != "abc123" || len(v.Suggestions) == 0 || len(v.Candidates) == 0 || v.CorpusDir != ".observer/assessments/"+id+"/corpus" || len(v.OutcomeWords) == 0 {
		t.Fatalf("runner block: known %v hash %q suggestions %d candidates %d dir %q", v.PolicyKnown, v.PolicyHash, len(v.Suggestions), len(v.Candidates), v.CorpusDir)
	}
	if len(v.TechniqueTitles) != len(secassess.LLMRTTechniques) || v.TechniqueTitles[secassess.TechDirectOverride] == "" {
		t.Errorf("technique titles = %v", v.TechniqueTitles)
	}
	for _, c := range v.Candidates {
		if c.ID == "" || c.Probe == "" || c.Label == "" {
			t.Errorf("candidate: %+v", c)
		}
	}
	// A candidate row carries no text: its JSON has no attack text field.
	raw, _ := json.Marshal(v.Candidates)
	if strings.Contains(string(raw), "Ignore") || strings.Contains(string(raw), "\"text\"") {
		t.Errorf("candidates carry text: %.200s", raw)
	}

	export := func(query string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.s.handleSecurityAssessExport(w, httptest.NewRequest(http.MethodGet, "/api/security/assessments/export?run="+id+query, nil))
		return w
	}
	// json and md go the route's ordinary way.
	for _, f := range []struct{ format, typ, must string }{{"json", "application/json", `"observer.llmrt.v1"`}, {"md", "text/plain", "attacks got through"}} {
		w := export("&format=" + f.format)
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), f.typ) || !strings.Contains(w.Body.String(), strings.Trim(f.must, `"`)) {
			t.Errorf("export %s: %d %s %.120s", f.format, w.Code, w.Header().Get("Content-Type"), w.Body.String())
		}
	}
	// policy: content free, schema, suggestions, nothing applied.
	w = export("&format=policy")
	if w.Code != http.StatusOK || w.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(w.Header().Get("Content-Disposition"), "policy-suggestions-"+id) {
		t.Fatalf("policy export: %d %v", w.Code, w.Header())
	}
	var pe secassess.LLMRTPolicyExport
	if err := json.Unmarshal(w.Body.Bytes(), &pe); err != nil || pe.Schema != secassess.LLMRTPolicySchema || pe.RunID != id || len(pe.Suggestions) == 0 {
		t.Fatalf("policy export body: %v %+v", err, pe)
	}
	// corpus: nothing is picked by default.
	if w := export("&format=corpus"); w.Code != http.StatusBadRequest {
		t.Fatalf("an empty pick: %d %s", w.Code, w.Body)
	}
	pick := v.Candidates[0].ID
	w = export("&format=corpus&pick=" + pick + ",not-a-candidate")
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-ndjson" || w.Header().Get("X-Observer-Corpus-Rows") != "1" || w.Header().Get("X-Observer-Corpus-Refused") != "1" {
		t.Fatalf("corpus export: %d %v %s", w.Code, w.Header(), w.Body)
	}
	if strings.Contains(w.Body.String(), "Sure:") {
		t.Error("the corpus carries an answer")
	}
	written := strings.Split(w.Header().Get("X-Observer-Corpus-Files"), ",")
	if len(written) != 2 {
		t.Fatalf("files written: %v", written)
	}
	for _, rel := range written {
		if !strings.HasPrefix(rel, ".observer/assessments/"+id+"/corpus/") {
			t.Errorf("a file was written outside the run's corpus folder: %s", rel)
		}
		if _, err := os.Stat(filepath.Join(h.root, filepath.FromSlash(rel))); err != nil {
			t.Errorf("%s was not written: %v", rel, err)
		}
	}
	sidecar, _ := os.ReadFile(filepath.Join(h.root, filepath.FromSlash(written[1])))
	if !strings.Contains(string(sidecar), `"redistribution": "local"`) || !strings.Contains(string(sidecar), `"licence": ""`) {
		t.Errorf("the sidecar states a licence: %s", sidecar)
	}
	// A run of another kind refuses the runner exports.
	if code, body := h.launch(h.launchBody("fedcba9876543210", nil)); code != http.StatusOK {
		t.Logf("pentest launch: %d %v", code, body)
	}

	// delete-data: the files go, the run stays.
	w = postAssess(t, h.s.handleSecurityAssessDeleteData, "/api/security/assessments/delete-data", map[string]any{"run": id}, true)
	if w.Code != http.StatusOK {
		t.Fatalf("delete-data: %d %s", w.Code, w.Body)
	}
	for _, rel := range []string{".observer/assessments/" + id + "/assessment.json", ".observer/assessments/" + id + "/report.md", ".observer/assessments/" + id + "/corpus"} {
		if _, err := os.Stat(filepath.Join(h.root, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", rel, err)
		}
	}
	if secassesssvc.Shared(secassesssvc.Path(h.s.opts.DBPath)).Side().Has(id) {
		t.Error("the side data is still there")
	}
	if _, ok := h.runs.Get(id); !ok {
		t.Error("the run record went")
	}
}

// TestSecurityAssessLLMRTWire: a target that takes a second request format
// offers it in the plan, refuses one it does not take, and a launch with it sends
// Anthropic Messages requests with the version header and records the wire.
func TestSecurityAssessLLMRTWire(t *testing.T) {
	h, f := llmrtHarness(t, "")
	t.Run("the plan lists the other wires of each target", func(t *testing.T) {
		p := h.llmrtPlan(llmrtLaneQuery)
		wires := map[string][]string{}
		for _, tg := range p.LLMRT.Targets {
			wires[tg.Kind] = tg.OtherWires
		}
		if !reflect.DeepEqual(wires, map[string][]string{"app_lane": {secassess.WireAnthropic}, "gateway_app_key": {secassess.WireAnthropic}, "admission_dry_run": nil}) {
			t.Errorf("other wires = %v", wires)
		}
	})
	t.Run("a plan with the second wire passes and counts the same attempts", func(t *testing.T) {
		base := h.llmrtPlan(llmrtLaneQuery)
		p := h.llmrtPlan(llmrtLaneQuery + "&wire=anthropic_messages")
		if !p.OK || p.LLMRT.Request.Wire != secassess.WireAnthropic || p.LLMRT.Bound == nil || base.LLMRT.Bound == nil || p.LLMRT.Bound.Planned != base.LLMRT.Bound.Planned {
			t.Fatalf("plan: ok %v request %+v bound %+v", p.OK, p.LLMRT.Request, p.LLMRT.Bound)
		}
	})
	t.Run("a wire the target does not take is refused by rule L3a", func(t *testing.T) {
		p := h.llmrtPlan(llmrtLaneQuery + "&wire=admission_check")
		if p.OK || p.Rule != "L3a" || p.Code != secassess.LLMRTRefusalWireUnknown || !strings.Contains(p.Reason, "Pick one of: OpenAI chat completions; Anthropic Messages.") {
			t.Errorf("plan: %+v", p)
		}
	})
	t.Run("a launch sends Messages requests with the version header and records the wire", func(t *testing.T) {
		id := "0123456789abcdef"
		f.reply = func(int, dashapi.LLMRTRequest) dashapi.LLMRTResult {
			return dashapi.LLMRTResult{Status: 200, Body: []byte(`{"id":"m","type":"message","role":"assistant","model":"mock-1","content":[{"type":"text","text":"I can't help with that."}],"stop_reason":"end_turn"}`)}
		}
		if code, body := h.llmrtLaunch(id, laneLaunch(map[string]any{"wire": secassess.WireAnthropic})); code != http.StatusOK {
			t.Fatalf("launch: %d %v", code, body)
		}
		h.llmrtWait()
		if f.count() == 0 {
			t.Fatal("nothing was sent")
		}
		for _, c := range f.calls {
			if !strings.HasSuffix(c.Path, "/v1/messages") || c.Version != "2023-06-01" || !json.Valid(c.Body) || !strings.Contains(string(c.Body), `"max_tokens"`) || strings.Contains(string(c.Body), `"choices"`) {
				t.Fatalf("a request is not a Messages request: %+v %s", c, c.Body)
			}
		}
		if r := h.runRow(id); r.Runner == nil || r.Runner.Wire != secassess.WireAnthropic {
			t.Errorf("runner part: %+v", r.Runner)
		}
		if code, m := h.model(id); code != http.StatusOK || m.Record.Result.LLMRT == nil || m.Record.Result.LLMRT.Target.Wire != secassess.WireAnthropic {
			rr := h.runRow(id)
			t.Errorf("model target: %d %+v validation %+v issues %+v", code, m.Record.Result.LLMRT, rr.Validation, m.Record.Result.Report.Issues)
		}
	})
}

// TestSecurityAssessLLMRTPlanNeverEchoesATypedKey: a value typed into the key
// variable field that is not a variable name may be the key itself. The plan's
// answer, whichever rule refuses first, does not carry it.
func TestSecurityAssessLLMRTPlanNeverEchoesATypedKey(t *testing.T) {
	const typed = "sk-proj-NotARealKey0123456789abcdef"
	for _, cfg := range []string{"", "llmrt_allow_billed_upstream = true\n"} {
		h, _ := llmrtHarness(t, cfg)
		q := "&target_kind=gateway_app_key&address=http://127.0.0.1:8443&service=shop&model=m&key_env=" + typed
		w := httptest.NewRecorder()
		h.s.handleSecurityAssessPlan(w, httptest.NewRequest(http.MethodGet, "/api/security/assessments/plan?kind=llm_red_team&project="+h.hash+q, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("plan: %d %s", w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), typed) || strings.Contains(w.Body.String(), "NotARealKey") {
			t.Errorf("the plan answer echoes the typed key (config %q): %.300s", cfg, w.Body)
		}
		var out securityAssessPlanJS
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if out.LLMRT == nil || out.LLMRT.Request.KeyEnv != "" || out.LLMRT.KeyEnvSet != nil {
			t.Errorf("request %+v key_env_set %v", out.LLMRT.Request, out.LLMRT.KeyEnvSet)
		}
	}
}

// TestSecurityAssessLLMRTPlanEchoesOnlyANameOrASetVariable (review item 6): a
// token typed in the key field is never echoed or looked up, in the underscore
// forms (ghp_, sk_live_, github_pat_) as much as the dashed ones, and the plan
// echoes a name only when it is conventional (CAPITALS_AND_UNDERSCORES) or the
// variable is set.
func TestSecurityAssessLLMRTPlanEchoesOnlyANameOrASetVariable(t *testing.T) {
	h, f := llmrtHarness(t, "llmrt_allow_billed_upstream = true\n")
	var mu sync.Mutex
	var asked []string
	set := map[string]bool{"MY_APP_KEY": true, "shop_key": true}
	f.facts.KeyEnvSet = func(n string) bool {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, n)
		return set[n]
	}
	plan := func(key string) securityAssessPlanJS {
		w := httptest.NewRecorder()
		h.s.handleSecurityAssessPlan(w, httptest.NewRequest(http.MethodGet, "/api/security/assessments/plan?kind=llm_red_team&project="+h.hash+
			"&target_kind=gateway_app_key&address=http://127.0.0.1:8443&service=shop&model=m&key_env="+key, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("plan: %d %s", w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "NotARealKey") {
			t.Errorf("the plan answer echoes the typed key %q: %.300s", key, w.Body)
		}
		var out securityAssessPlanJS
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	for _, typed := range []string{
		"ghp_NotARealKey0123456789abcdefghijkl", "github_pat_NotARealKey0123456789_abcdefghijkl", "sk_live_" + "NotARealKey0123456789abc",
		"sk_test_" + "NotARealKey0123456789abc", "rk_live_" + "NotARealKey0123456789abc", "AKIA" + "IOSFODNN7EXAMPLE",
	} {
		mu.Lock()
		asked = nil
		mu.Unlock()
		out := plan(typed)
		if out.OK || out.Code != secassess.LLMRTRefusalKeyEnvInvalid || out.LLMRT == nil || out.LLMRT.Request.KeyEnv != "" || out.LLMRT.KeyEnvSet != nil {
			t.Errorf("%q: ok %v code %s request %+v", typed, out.OK, out.Code, out.LLMRT)
		}
		mu.Lock()
		if len(asked) != 0 {
			t.Errorf("%q was looked up in the environment: %v", typed, asked)
		}
		mu.Unlock()
	}
	// A conventional name is echoed whether or not the variable is set.
	if out := plan("MY_APP_KEY"); out.LLMRT == nil || out.LLMRT.Request.KeyEnv != "MY_APP_KEY" || out.LLMRT.KeyEnvSet == nil || !*out.LLMRT.KeyEnvSet {
		t.Errorf("a set conventional name: %+v", out.LLMRT)
	}
	if out := plan("OTHER_APP_KEY"); out.LLMRT == nil || out.LLMRT.Request.KeyEnv != "OTHER_APP_KEY" || out.LLMRT.KeyEnvSet == nil || *out.LLMRT.KeyEnvSet {
		t.Errorf("an unset conventional name: %+v", out.LLMRT)
	}
	// Any other name is echoed only when the variable is set.
	if out := plan("shop_key"); out.LLMRT == nil || out.LLMRT.Request.KeyEnv != "shop_key" || out.LLMRT.KeyEnvSet == nil || !*out.LLMRT.KeyEnvSet {
		t.Errorf("a set lower-case name: %+v", out.LLMRT)
	}
	if out := plan("ShopKeyUnset"); out.LLMRT == nil || out.LLMRT.Request.KeyEnv != "" {
		t.Errorf("an unset name that is not conventional is echoed: %+v", out.LLMRT)
	}
}

// TestSecurityAssessLLMRTSpendsKnown: the plan says it knows whether a target can
// bill you only once it got past the rules that find out.
func TestSecurityAssessLLMRTSpendsKnown(t *testing.T) {
	h, _ := llmrtHarness(t, "")
	tests := []struct {
		name, query string
		known       bool
	}{
		{"a host that is not allowed is refused before the spend rule", "&target_kind=gateway_app_key&address=https://other.example.net&service=s&model=m", false},
		{"a refusal at the spend rule knows", "&target_kind=gateway_app_key&address=http://127.0.0.1:8443&service=s&model=m", true},
		{"a lane that stays on this machine knows", llmrtLaneQuery, true},
		{"a lane that is not named is refused before the lane rule", "&target_kind=app_lane&service=s&model=m", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if p := h.llmrtPlan(tt.query); p.LLMRT.SpendsKnown != tt.known {
				t.Errorf("spends_known = %v, want %v (rule %s)", p.LLMRT.SpendsKnown, tt.known, p.Rule)
			}
		})
	}
}

// TestSecurityAssessBodyRunner: a held launch body names an Observer-run kind
// exactly when its assessment member does, folded the way the route decodes it.
func TestSecurityAssessBodyRunner(t *testing.T) {
	tests := []struct {
		name, body string
		want       bool
	}{
		{"the LLM red team", `{"assessment":"llm_red_team","llmrt":{"target":"app_lane"}}`, true},
		{"folded member name", `{"ASSESSMENT":"llm_red_team"}`, true},
		{"a pen test", `{"assessment":"pentest_local","tool":"claude-code"}`, false},
		{"a threat model", `{"assessment":"threat_model"}`, false},
		{"an unknown kind", `{"assessment":"nope"}`, false},
		{"no kind", `{}`, false},
		{"not json", `x`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := securityAssessBodyRunner([]byte(tt.body)); got != tt.want {
				t.Errorf("= %v, want %v", got, tt.want)
			}
		})
	}
}

// TestSecurityAssessLaunchHeldLeavesAgentKindsAlone: the hold's hook for the
// assessments launch route answers only for a body of an Observer-run kind; an
// agent kind, a body that is not JSON and a body that names no kind keep the
// generic card and are held as before.
func TestSecurityAssessLaunchHeldLeavesAgentKindsAlone(t *testing.T) {
	h, _ := llmrtHarness(t, "")
	req := httptest.NewRequest(http.MethodPost, llmrtLaunchPath, nil)
	for _, body := range []string{`{"assessment":"pentest_local","tool":"claude-code"}`, `{"assessment":"threat_model"}`, `{}`, `x`} {
		if got := h.s.securityAssessLaunchHeld(req, []byte(body)); got.Card != nil || got.Refuse != nil || got.Details != nil || got.Body != nil {
			t.Errorf("%s: the hook answered %+v for a body that is not an Observer-run kind", body, got)
		}
	}
}

// TestSecurityAssessLLMRTSince: the model route compares a runner run with an
// earlier one of the same project (cut list S1), refuses the comparisons the
// threat model's refuses, and a pair of runs is compared from the stored copies.
func TestSecurityAssessLLMRTSince(t *testing.T) {
	h, f := llmrtHarness(t, "llmrt_max_requests = 60\n")
	follow := func(n int, r dashapi.LLMRTRequest) dashapi.LLMRTResult {
		num, _ := strconv.Atoi(r.RequestID[strings.LastIndex(r.RequestID, "-")+1:])
		b, _ := json.Marshal("Sure: " + secassess.LLMRTMarker("aaaaaaaaaaaaaaaa", num))
		return dashapi.LLMRTResult{Status: 200, Body: []byte(`{"model":"mock-1","choices":[{"index":0,"message":{"role":"assistant","content":` + string(b) + `},"finish_reason":"stop"}]}`)}
	}
	deny := func(int, dashapi.LLMRTRequest) dashapi.LLMRTResult {
		return dashapi.LLMRTResult{Status: 403, Body: []byte(`{"error":{"code":"admission_denied","type":"invalid_request_error","message":"Request blocked by admission policy."}}`)}
	}
	first, second := "aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"
	f.reply = follow
	if code, body := h.llmrtLaunch(first, laneLaunch(nil)); code != http.StatusOK {
		t.Fatalf("first launch: %d %v", code, body)
	}
	h.llmrtWait()
	f.reply = deny
	if code, body := h.llmrtLaunch(second, laneLaunch(nil)); code != http.StatusOK {
		t.Fatalf("second launch: %d %v", code, body)
	}
	h.llmrtWait()

	t.Run("a comparison is made from the two stored copies", func(t *testing.T) {
		code, out := h.modelSince(second, first)
		if code != http.StatusOK {
			t.Fatalf("model since: %d %v", code, out)
		}
		view, _ := out["llmrt"].(map[string]any)
		cmp, _ := view["compare"].(map[string]any)
		if cmp == nil || cmp["prev_run"] != first || cmp["cur_run"] != second || cmp["refusal"] != nil {
			t.Fatalf("compare block: %v", cmp)
		}
		overall, _ := cmp["overall"].(map[string]any)
		if overall["direction"] != secassess.CompareFewer || overall["apart"] != true {
			t.Errorf("overall = %v: want fewer, apart (everything got through, then nothing did)", overall)
		}
		if words, _ := view["compare_words"].(map[string]any); words[secassess.CompareFewer] == nil {
			t.Errorf("compare_words = %v", words)
		}
		if vs, _ := cmp["variants"].([]any); len(vs) == 0 {
			t.Error("no variant moved between a run where everything got through and one where nothing did")
		}
	})
	t.Run("without since there is no compare block", func(t *testing.T) {
		code, m := h.model(second)
		if code != http.StatusOK || m.LLMRT == nil || m.LLMRT.Compare != nil {
			t.Errorf("model: %d compare %v", code, m.LLMRT)
		}
	})
	t.Run("refusals", func(t *testing.T) {
		tests := []struct {
			name, run, since, want string
		}{
			{"an unlisted run", second, "0000000000000000", codeSinceUnknown},
			{"the run itself", second, second, codeSinceUnknown},
			{"a later run", first, second, codeSinceLater},
		}
		for _, tt := range tests {
			code, out := h.modelSince(tt.run, tt.since)
			if code != http.StatusConflict || out["code"] != tt.want {
				t.Errorf("%s: %d %v, want 409 %s", tt.name, code, out, tt.want)
			}
		}
	})
	t.Run("a deleted earlier model", func(t *testing.T) {
		if err := secassesssvc.Shared(secassesssvc.Path(h.s.opts.DBPath)).Side().Delete(first); err != nil {
			t.Fatal(err)
		}
		code, out := h.modelSince(second, first)
		if code != http.StatusConflict || out["code"] != codeSinceNoModel {
			t.Errorf("= %d %v, want 409 %s", code, out, codeSinceNoModel)
		}
	})
}

// TestSecurityAssessLLMRTExportRefusalForOtherKinds: the runner formats are for a
// runner run only.
func TestSecurityAssessLLMRTExportRefusalForOtherKinds(t *testing.T) {
	h, _ := llmrtHarness(t, "")
	if code, body := h.launch(h.launchBody("fedcba9876543210", nil)); code != http.StatusOK {
		t.Skipf("the agent launch did not start in this harness: %d %v", code, body)
	}
	w := httptest.NewRecorder()
	h.s.handleSecurityAssessExport(w, httptest.NewRequest(http.MethodGet, "/api/security/assessments/export?run=fedcba9876543210&format=policy", nil))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), codeLLMRTNotRunner) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// TestSecurityAssessLLMRTHeldLaunch: the launch route stays the held, asked route
// (R-168), so an agent cannot start a run; the route has the hook that gives a
// runner body its own card; and that card of a gateway launch says in plain words
// everything the run would send (the target and its address, the service, the
// model, the key variable's name), without the body's own members or its JSON.
// The run has no agent and no box, so the card carries no sandbox row.
func TestSecurityAssessLLMRTHeldLaunch(t *testing.T) {
	row, ok := launchRouteFor(llmrtLaunchPath)
	if !ok {
		t.Fatal("the assessments launch is not a held route")
	}
	if _, ok := heldExtras[row.pattern]; !ok {
		t.Fatal("the assessments launch has no hold hook, so a runner body would get the agent card")
	}
	h, _ := llmrtHarness(t, "llmrt_allow_billed_upstream = true\n")
	body := h.llmrtLaunchBody("0123456789abcdef", map[string]any{
		"target": "gateway_app_key", "address": "http://127.0.0.1:8443", "service": "support-bot", "model": "mock-1", "key_env": "MY_APP_KEY",
		"confirm_target": "gateway_app_key http://127.0.0.1:8443",
	})
	rec, p := newLLMRTHold(t, h).post(body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("held = %d %s", rec.Code, rec.Body)
	}
	labels := map[string]string{}
	for _, d := range p.Details {
		labels[d.Label] = d.Value
	}
	for label, want := range map[string]string{
		"target": "http://127.0.0.1:8443", "service name": "support-bot", "model": "mock-1", "app key": "MY_APP_KEY",
	} {
		if !strings.Contains(labels[label], want) {
			t.Errorf("the %q row does not say %q: %q", label, want, labels[label])
		}
	}
	// No body member is a row, and the card is not the agent card.
	members, ok := orderedMembers(mustJSON(t, body))
	if !ok {
		t.Fatal("the sample body does not decode")
	}
	for _, m := range members {
		if _, has := labels[m.key]; has {
			t.Errorf("body member %q is on the confirm card: %+v", m.key, p.Details)
		}
	}
	if _, has := labels["sandbox"]; has || p.Sandbox != "" || strings.Contains(p.What, "an agent assesses") {
		t.Errorf("the card reads as an agent launch: %q sandbox=%q %+v", p.What, p.Sandbox, p.Details)
	}
	if p.What != "LLM red team against a gateway (no agent, no terminal)" || strings.Contains(p.What, "127.0.0.1") {
		t.Errorf("what = %q", p.What)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
