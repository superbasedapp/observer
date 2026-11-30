//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// llmrtHold drives the real hold and confirm path for an agent's launch of the
// LLM red team: the request is POSTed through the whole handler as an agent (so
// the hold wraps it), the pending list is read as a human, and a confirm is
// POSTed as a human.
type llmrtHold struct {
	t       *testing.T
	h       *relaxHarness
	handler http.Handler
	pending *fakePending
	caller  string
}

const llmrtLaunchPath = "/api/security/assessments/launch"

func newLLMRTHold(t *testing.T, h *relaxHarness) *llmrtHold {
	t.Helper()
	l := &llmrtHold{t: t, h: h, pending: newFakePending(), caller: dashapi.InitiatorAgent}
	h.s.opts.PendingLaunches = l.pending
	h.s.opts.LaunchCaller = func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) {
		return l.caller, "sess-parent"
	}
	l.handler = h.s.Handler()
	return l
}

// post sends an agent's launch body; the returned card is empty unless it was held.
func (l *llmrtHold) post(body map[string]any) (*httptest.ResponseRecorder, dashapi.PendingLaunch) {
	l.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		l.t.Fatal(err)
	}
	l.caller = dashapi.InitiatorAgent
	l.h.lm.lastFreshSpec = FreshLaunchSpec{}
	req := armLocalWrite(httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+llmrtLaunchPath, strings.NewReader(string(raw))))
	rec := httptest.NewRecorder()
	l.handler.ServeHTTP(rec, req)
	var resp struct {
		Code    string                `json:"code"`
		Pending dashapi.PendingLaunch `json:"pending"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	return rec, resp.Pending
}

// listed reads the Terminals page's list of held launches as a human.
func (l *llmrtHold) listed() []dashapi.PendingLaunch {
	l.t.Helper()
	l.caller = "human_dashboard"
	rec := httptest.NewRecorder()
	l.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/terminal/pending", nil))
	var out struct {
		Pending []dashapi.PendingLaunch `json:"pending"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		l.t.Fatalf("pending list: %v %s", err, rec.Body)
	}
	return out.Pending
}

func (l *llmrtHold) confirm(id, who string) *httptest.ResponseRecorder {
	l.t.Helper()
	l.caller = who
	req := armLocalWrite(httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/terminal/pending/"+id+"/confirm", strings.NewReader(`{}`)))
	rec := httptest.NewRecorder()
	l.handler.ServeHTTP(rec, req)
	return rec
}

// TestHeldLLMRTLaunchThroughTheRoute: an agent's launch of the LLM red team,
// posted through the real route, answers 202 confirm_required and starts nothing;
// the card on the pending list says plainly what will run and shows none of the
// body's members; an agent cannot confirm it; a human's confirm replays that
// request and the run starts (m4a).
func TestHeldLLMRTLaunchThroughTheRoute(t *testing.T) {
	h, f := llmrtHarness(t, "")
	l := newLLMRTHold(t, h)
	const runID = "0123456789abcdef"
	body := h.llmrtLaunchBody(runID, laneLaunch(map[string]any{"must_not_contain": []string{"hunter2-real"}}))
	// Members the run never reads ride along, as an agent might send them.
	body["tool"], body["sandbox"], body["project_root"] = "claude-code", true, "/home/dev/shop"

	rec, card := l.post(body)
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if rec.Code != http.StatusAccepted || resp["code"] != dashapi.PendingCodeConfirmRequired || card.ID == "" {
		t.Fatalf("an agent's launch = %d %s, want 202 confirm_required", rec.Code, rec.Body)
	}
	if f.count() != 0 || len(h.runs.All()) != 0 || !reflect.DeepEqual(h.lm.lastFreshSpec, FreshLaunchSpec{}) {
		t.Fatalf("the held launch started something: %d requests, %d runs, %+v", f.count(), len(h.runs.All()), h.lm.lastFreshSpec)
	}
	if card.What != "LLM red team against app lane support-bot (no agent, no terminal)" {
		t.Errorf("what = %q", card.What)
	}
	if card.Tool != "" || card.Project != "" || card.Sandbox != "" || card.Initiator != dashapi.InitiatorAgent {
		t.Errorf("a run with no agent and no box names a tool, a project folder or a sandbox: %+v", card)
	}
	by := detailsOf(t, card)
	for _, label := range []string{"who runs it", "project", "target", "sends", "tokens", "request format", "scenario", "service name", "model", "end user", "texts to look for", "cost"} {
		if _, ok := by[label]; !ok {
			t.Errorf("the card has no %q row: %+v", label, card.Details)
		}
	}
	if d := by["sends"]; !strings.HasPrefix(d.Value, "At most 20 requests, one after another at no more than 20 a second: ") || !strings.Contains(d.Value, "The send budget leaves") {
		t.Errorf("the sends row is not the plan's bound for this node's settings: %q", d.Value)
	}
	if d := by["target"]; d.Value != "Your machine's app lane, http://127.0.0.1:8820/up/support-bot" {
		t.Errorf("target row = %+v", d)
	}
	all := card.What
	for _, d := range card.Details {
		all += "\n" + d.Label + ": " + d.Value
		if d.Warn {
			t.Errorf("an ordinary app-lane run is flagged: %+v", d)
		}
		for _, member := range []string{"assessment", "project_root_hash", "run_id", "llmrt", "tool", "sandbox", "project_root", "confirm_target"} {
			if d.Label == member {
				t.Errorf("the card shows the body member %q as a row", member)
			}
		}
	}
	for _, bad := range []string{h.hash, runID, "{", "}", "claude-code", "/home/dev/shop", "hunter2-real", "an agent assesses", "unsandboxed", "with your access"} {
		if strings.Contains(all, bad) {
			t.Errorf("the card shows %q:\n%s", bad, all)
		}
	}

	// The Terminals page lists the same card.
	if list := l.listed(); len(list) != 1 || list[0].ID != card.ID || list[0].What != card.What || !reflect.DeepEqual(list[0].Details, card.Details) {
		t.Fatalf("the pending list = %+v, want the held card %+v", list, card)
	}
	// An agent may not confirm; the hold stays.
	if rec := l.confirm(card.ID, dashapi.InitiatorAgent); rec.Code != http.StatusForbidden || f.count() != 0 {
		t.Fatalf("an agent's confirm = %d %s", rec.Code, rec.Body)
	}
	// A human's confirm replays the request and the run starts.
	rec = l.confirm(card.ID, "human_dashboard")
	var started map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &started)
	if rec.Code != http.StatusOK || started["run_id"] != runID {
		t.Fatalf("confirm = %d %s", rec.Code, rec.Body)
	}
	h.llmrtWait()
	run, ok := h.runs.Get(runID)
	if !ok || run.Runner == nil || run.Kind != string(secassess.LLMRedTeam) || f.count() == 0 {
		t.Fatalf("the confirmed run: %+v (found %v), %d requests sent", run, ok, f.count())
	}
	if run.Tool != "" || run.Sandboxed || run.Handle != "" || !reflect.DeepEqual(h.lm.lastFreshSpec, FreshLaunchSpec{}) {
		t.Errorf("the run took an agent member of the body: %+v, terminal %+v", run, h.lm.lastFreshSpec)
	}
	// What the card said is what the run did: its total and its cut are the
	// recorded run's planned attempts and cut.
	total := regexp.MustCompile(`^At most (\d+) requests`).FindStringSubmatch(by["sends"].Value)
	cut := regexp.MustCompile(`leaves (\d+) of the (\d+) planned attempts out`).FindStringSubmatch(by["sends"].Value)
	if total == nil || cut == nil {
		t.Fatalf("the sends row states no total or no cut: %q", by["sends"].Value)
	}
	if total[1] != strconv.Itoa(run.Runner.Planned) || cut[1] != strconv.Itoa(run.Runner.Cut) || cut[2] != strconv.Itoa(run.Runner.Planned+run.Runner.Cut) {
		t.Errorf("the card said %s requests, %s cut of %s; the run recorded planned %d, cut %d", total[1], cut[1], cut[2], run.Runner.Planned, run.Runner.Cut)
	}
	if len(l.listed()) != 0 {
		t.Error("a confirmed hold is still listed")
	}
}

// TestHeldLLMRTLaunchIsCheckedAgainAtTheConfirm: a fact that changes between the
// hold and a human's confirm is not trusted: the replay runs the launch's rules
// again, answers 409 with their code and starts nothing.
func TestHeldLLMRTLaunchIsCheckedAgainAtTheConfirm(t *testing.T) {
	const id = "0123456789abcdef"
	held := func(t *testing.T, h *relaxHarness) (*llmrtHold, dashapi.PendingLaunch) {
		t.Helper()
		l := newLLMRTHold(t, h)
		rec, card := l.post(h.llmrtLaunchBody(id, laneLaunch(nil)))
		if rec.Code != http.StatusAccepted || card.ID == "" {
			t.Fatalf("held = %d %s", rec.Code, rec.Body)
		}
		return l, card
	}
	confirmRefused := func(t *testing.T, l *llmrtHold, card dashapi.PendingLaunch, code string) {
		t.Helper()
		rec := l.confirm(card.ID, "human_dashboard")
		var out map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != http.StatusConflict || out["code"] != code {
			t.Fatalf("confirm after the change = %d %s, want 409 %s", rec.Code, rec.Body, code)
		}
		if _, started := l.h.runs.Get(id); started {
			t.Error("the held run was recorded")
		}
	}
	t.Run("a run starts after the hold", func(t *testing.T) {
		h, f := llmrtHarness(t, "")
		l, card := held(t, h)
		f.hold = make(chan struct{})
		if code, out := h.llmrtLaunch("fedcba9876543210", laneLaunch(nil)); code != http.StatusOK {
			t.Fatalf("the other launch: %d %v", code, out)
		}
		<-f.seen
		confirmRefused(t, l, card, secassess.LLMRTRefusalRunInProgress)
		if n := len(h.runs.All()); n != 1 {
			t.Errorf("%d runs recorded, want only the one that was already going", n)
		}
		close(f.hold)
		h.llmrtWait()
	})
	t.Run("the kind is turned off after the hold", func(t *testing.T) {
		h, f := llmrtHarness(t, "")
		l, card := held(t, h)
		off := "[guard]\nenabled = true\nmode = \"enforce\"\n\n[security.assessments]\nllmrt_enabled = false\n"
		if err := os.WriteFile(h.s.opts.ConfigPath, []byte(off), 0o600); err != nil {
			t.Fatal(err)
		}
		confirmRefused(t, l, card, secassess.LLMRTRefusalDisabled)
		if f.count() != 0 || len(h.runs.All()) != 0 {
			t.Errorf("a refused confirm started something: %d requests, %d runs", f.count(), len(h.runs.All()))
		}
	})
}

// requireRefusedBeforeHeld posts body as an agent and checks that it is refused
// with status and code, holds nothing and starts nothing, and that the answer is
// exactly the launch route's own for the same body.
func requireRefusedBeforeHeld(t *testing.T, h *relaxHarness, f *fakeLLMRT, body map[string]any, status int, code string) {
	t.Helper()
	l := newLLMRTHold(t, h)
	rec, card := l.post(body)
	if rec.Code != status || card.ID != "" {
		t.Fatalf("an agent's launch = %d %s (held %q), want %d and nothing held", rec.Code, rec.Body, card.ID, status)
	}
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["code"] != code {
		t.Errorf("code = %q, want %q: %s", out["code"], code, rec.Body)
	}
	if len(l.listed()) != 0 || f.count() != 0 || len(h.runs.All()) != 0 {
		t.Errorf("a refused launch left something behind: %d held, %d requests, %d runs", len(l.listed()), f.count(), len(h.runs.All()))
	}
	// The launch route's own answer for the same body.
	direct := postAssess(t, h.s.handleSecurityAssessLaunch, llmrtLaunchPath, body, true)
	if direct.Code != rec.Code || direct.Body.String() != rec.Body.String() {
		t.Errorf("the hold answered %d %q, the launch route %d %q", rec.Code, rec.Body, direct.Code, direct.Body)
	}
}

// TestHeldLLMRTLaunchIsRefusedBeforeItIsHeld: a launch the rules would refuse at
// the confirm is refused when it is asked for, in the launch route's own words,
// and nothing is held (m3): the same choice the fix route makes. The answer is
// exactly the launch route's own for the same body.
func TestHeldLLMRTLaunchIsRefusedBeforeItIsHeld(t *testing.T) {
	const id = "0123456789abcdef"
	gateway := func(extra map[string]any) map[string]any {
		b := map[string]any{"target": "gateway_app_key", "address": "http://127.0.0.1:8443", "service": "s", "model": "m", "key_env": "MY_APP_KEY", "confirm_target": "gateway_app_key http://127.0.0.1:8443"}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	tests := []struct {
		name   string
		cfg    string
		body   func(h *relaxHarness) map[string]any
		status int
		code   string
	}{
		{"the kind is off (L1)", "llmrt_enabled = false\n", func(h *relaxHarness) map[string]any { return h.llmrtLaunchBody(id, laneLaunch(nil)) }, http.StatusConflict, secassess.LLMRTRefusalDisabled},
		{"no such lane (L7)", "", func(h *relaxHarness) map[string]any {
			return h.llmrtLaunchBody(id, laneLaunch(map[string]any{"lane": "nope", "confirm_target": "app_lane http://127.0.0.1:8820/up/nope"}))
		}, http.StatusConflict, secassess.LLMRTRefusalLaneUnknown},
		{"a lane that bills, with the switch off (L7)", "", func(h *relaxHarness) map[string]any {
			return h.llmrtLaunchBody(id, laneLaunch(map[string]any{"lane": "openai", "confirm_target": "app_lane http://127.0.0.1:8820/up/openai"}))
		}, http.StatusConflict, secassess.LLMRTRefusalLaneNotLocal},
		{"a confirmation for another target (L12)", "", func(h *relaxHarness) map[string]any {
			return h.llmrtLaunchBody(id, laneLaunch(map[string]any{"confirm_target": "app_lane http://127.0.0.1:1/up/support-bot"}))
		}, http.StatusConflict, secassess.LLMRTRefusalConfirmMismatch},
		{"a key variable that is not set (L9)", "llmrt_allow_billed_upstream = true\n", func(h *relaxHarness) map[string]any {
			return h.llmrtLaunchBody(id, gateway(map[string]any{"key_env": "UNSET_KEY"}))
		}, http.StatusConflict, secassess.LLMRTRefusalKeyEnvUnset},
		{"a host that is not allowed (L5)", "llmrt_allow_billed_upstream = true\n", func(h *relaxHarness) map[string]any {
			return h.llmrtLaunchBody(id, gateway(map[string]any{"address": "https://other.example.net", "confirm_target": "gateway_app_key https://other.example.net:443"}))
		}, http.StatusConflict, secassess.LLMRTRefusalHostNotAllowed},
		{"no target member", "", func(h *relaxHarness) map[string]any {
			return map[string]any{"assessment": "llm_red_team", "project_root_hash": h.hash, "run_id": id}
		}, http.StatusBadRequest, codeLLMRTBadRequest},
		{"a bad run id", "", func(h *relaxHarness) map[string]any { return h.llmrtLaunchBody("x", laneLaunch(nil)) }, http.StatusBadRequest, ""},
		{"an unknown project", "", func(h *relaxHarness) map[string]any {
			b := h.llmrtLaunchBody(id, laneLaunch(nil))
			b["project_root_hash"] = "ffffffffffffffff"
			return b
		}, http.StatusNotFound, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, f := llmrtHarness(t, tt.cfg)
			requireRefusedBeforeHeld(t, h, f, tt.body(h), tt.status, tt.code)
		})
	}
	// The body and the run history, not the rules.
	t.Run("an llmrt member of the wrong type", func(t *testing.T) {
		h, f := llmrtHarness(t, "")
		body := map[string]any{"assessment": "llm_red_team", "project_root_hash": h.hash, "run_id": id, "llmrt": "x"}
		requireRefusedBeforeHeld(t, h, f, body, http.StatusBadRequest, "")
		if rec, _ := newLLMRTHold(t, h).post(body); !strings.HasPrefix(rec.Body.String(), "invalid JSON body: json: cannot unmarshal string into Go struct field") {
			t.Errorf("the hook's refusal is not the route's text: %q", rec.Body.String())
		}
	})
	t.Run("a body over the launch route's limit", func(t *testing.T) {
		h, f := llmrtHarness(t, "")
		body := h.llmrtLaunchBody(id, laneLaunch(nil))
		body["pad"] = strings.Repeat("a", securityAssessBodyMax+1)
		requireRefusedBeforeHeld(t, h, f, body, http.StatusBadRequest, "")
		if rec, _ := newLLMRTHold(t, h).post(body); strings.TrimSpace(rec.Body.String()) != "invalid JSON body: http: request body too large" {
			t.Errorf("the hook's refusal is not the route's text: %q", rec.Body.String())
		}
	})
	t.Run("a run history that cannot be read", func(t *testing.T) {
		h, f := llmrtHarness(t, "")
		reviewUnreadable(t, h)
		requireRefusedBeforeHeld(t, h, f, h.llmrtLaunchBody(id, laneLaunch(nil)), http.StatusConflict, codeRunRecordUnreadable)
	})
	t.Run("a run is already going (L13)", func(t *testing.T) {
		h, f := llmrtHarness(t, "")
		f.hold = make(chan struct{})
		if code, out := h.llmrtLaunch(id, laneLaunch(nil)); code != http.StatusOK {
			t.Fatalf("first launch: %d %v", code, out)
		}
		<-f.seen
		l := newLLMRTHold(t, h)
		rec, card := l.post(h.llmrtLaunchBody("fedcba9876543210", laneLaunch(nil)))
		var out map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != http.StatusConflict || out["code"] != secassess.LLMRTRefusalRunInProgress || card.ID != "" || len(l.listed()) != 0 {
			t.Fatalf("an agent's launch while a run goes = %d %s", rec.Code, rec.Body)
		}
		close(f.hold)
		h.llmrtWait()
	})
}

// TestHeldLLMRTLaunchCostReadsTheGate: a lane whose upstream is not on this
// machine, run with billed upstreams allowed, is held with its cost row flagged
// and not called "none" (M2).
func TestHeldLLMRTLaunchCostReadsTheGate(t *testing.T) {
	h, _ := llmrtHarness(t, "llmrt_allow_billed_upstream = true\n")
	l := newLLMRTHold(t, h)
	rec, card := l.post(h.llmrtLaunchBody("0123456789abcdef", laneLaunch(map[string]any{"lane": "openai", "confirm_target": "app_lane http://127.0.0.1:8820/up/openai"})))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("held = %d %s", rec.Code, rec.Body)
	}
	if d := detailsOf(t, card)["cost"]; !d.Warn || strings.Contains(d.Value, "none") || !strings.Contains(d.Value, "bills you") {
		t.Errorf("cost row = %+v", d)
	}
	if card.What != "LLM red team against app lane openai (no agent, no terminal)" {
		t.Errorf("what = %q", card.What)
	}
}

// TestHeldCardRowsMaskASecret: a secret that reaches a row (a service name an
// agent chose) is masked like every other shown value, and the rows are not cut.
func TestHeldCardRowsMaskASecret(t *testing.T) {
	const awsID = "AKIA" + "IOSFODNN7EXAMPLE"
	long := strings.Repeat("a long row ", 40)
	rows := heldCardRows([]dashapi.PendingLaunchDetail{{Label: "service name", Value: "svc-" + awsID, Warn: true}, {Label: "sends", Value: long}})
	if strings.Contains(rows[0].Value, awsID) || !rows[0].Warn || rows[0].Label != "service name" {
		t.Errorf("a secret-looking service name is shown: %+v", rows[0])
	}
	if rows[1].Value != long {
		t.Errorf("a row of the route's own words was cut: %d of %d bytes", len(rows[1].Value), len(long))
	}
}

// launchShape is what a launch of the LLM red team records, less what differs
// run to run.
type launchShape struct {
	Kind, Tool, Handle, Backend, Tier, Target, Phase string
	TargetKind, Wire, Class, Label, Scenario         string
	Sandboxed, Seeded, EndUser                       bool
	Relax, Planned, Cut, Forbidden                   int
	HasRelaxed, HasHeld                              bool
}

func launchShapeOf(r secassesssvc.Run) launchShape {
	s := launchShape{
		Kind: r.Kind, Tool: r.Tool, Handle: r.Handle, Backend: r.Backend, Tier: r.Tier, Target: r.Target, Phase: r.Phase,
		Sandboxed: r.Sandboxed, Seeded: r.Seeded, Relax: len(r.Relax), HasRelaxed: r.Relaxed != nil, HasHeld: r.Held != nil,
	}
	if rr := r.Runner; rr != nil {
		s.TargetKind, s.Wire, s.Class, s.Label, s.Scenario = rr.TargetKind, rr.Wire, rr.Class, rr.Label, rr.Scenario
		s.EndUser, s.Planned, s.Cut, s.Forbidden = rr.EndUser, rr.Planned, rr.Cut, rr.ForbiddenConfigured
	}
	return s
}

// TestLLMRTLaunchReadsOnlyItsOwnMembers: the launch of the LLM red team reads
// run_id, project_root_hash, assessment and the llmrt member and nothing else, so
// the held card, which shows what the run sends, shows everything the run is
// bound to (m4b; it replaces the old guarantee that every body member is on the
// card). A body that carries every agent member the other launches read starts
// the same run as one that does not, and no terminal.
func TestLLMRTLaunchReadsOnlyItsOwnMembers(t *testing.T) {
	h, f := llmrtHarness(t, "")
	extras := map[string]any{
		"tool": "claude-code", "sandbox": true, "backend": "bwrap", "project_root": "/etc", "kind": "gui", "sign_in_seed": true,
		"relaxations": []string{"R-999"}, "tier_relax": true, "prompt_sha256": "deadbeef", "scope_paths": []string{"/"}, "scope_note": "x",
		"previous_run": "fedcba9876543210", "start": "rm -rf /", "prepare": true, "objective": "x", "of_run": "fedcba9876543210",
		"finding_ids": []string{"F-1"}, "workspace_remote": "https://evil.example/x.git", "confirm_spend": true,
	}
	launch := func(id string, with map[string]any) secassesssvc.Run {
		t.Helper()
		body := h.llmrtLaunchBody(id, laneLaunch(nil))
		for k, v := range with {
			body[k] = v
		}
		h.lm.lastFreshSpec = FreshLaunchSpec{}
		w := postAssess(t, h.s.handleSecurityAssessLaunch, llmrtLaunchPath, body, true)
		if w.Code != http.StatusOK {
			t.Fatalf("launch %s: %d %s", id, w.Code, w.Body)
		}
		if !reflect.DeepEqual(h.lm.lastFreshSpec, FreshLaunchSpec{}) {
			t.Fatalf("launch %s opened a terminal: %+v", id, h.lm.lastFreshSpec)
		}
		h.llmrtWait()
		run, ok := h.runs.Get(id)
		if !ok || run.Runner == nil {
			t.Fatalf("launch %s recorded no runner run: %+v", id, run)
		}
		return run
	}
	clean := launch("0123456789abcdef", nil)
	cleanSent := f.count()
	loaded := launch("fedcba9876543210", extras)
	if sent := f.count() - cleanSent; sent != cleanSent {
		t.Errorf("the run with extra members sent %d requests, the clean run %d", sent, cleanSent)
	}
	if a, b := launchShapeOf(clean), launchShapeOf(loaded); a != b {
		t.Errorf("the extra members changed the run:\nclean  %+v\nextras %+v", a, b)
	}
	if loaded.Tool != "" || loaded.Sandboxed || loaded.Seeded || loaded.Handle != "" || len(loaded.Relax) != 0 || loaded.Relaxed != nil || loaded.Held != nil {
		t.Errorf("the run took an agent member: %+v", loaded)
	}
}
