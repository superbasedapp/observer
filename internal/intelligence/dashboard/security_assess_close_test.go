//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/agentlaunch"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/termrun"
)

// secCloseMayConfirm is dashapi.Options.MayConfirm as the daemon wires it: the
// held-launch confirm rule over the caller's initiator (cmd/observer's
// dashboardMayConfirm).
func secCloseMayConfirm(initiator string) (bool, string, string) {
	return agentlaunch.MayConfirm(agentlaunch.ConfirmFacts{Origin: termrun.Origin{Initiator: termrun.Initiator(initiator)}})
}

// TestSecurityAssessCloseRefusals: the close route refuses before it reads
// anything it should not act on. A run that is not a finished pen test of an
// agent's (a threat model, or an Observer-run red team, which sent its own
// requests so there is nothing to replay) cannot be closed from a replay (an API
// access test closes from a newer test: security_assess_apitest_rerun_e2e_test.go); an unknown run, a missing finding and a missing confirm token are
// refused; and a process an AI agent started is refused whatever it names.
func TestSecurityAssessCloseRefusals(t *testing.T) {
	h, id := modelHarness(t, true)
	h.s.opts.MayConfirm = secCloseMayConfirm
	// The caller the daemon would resolve: a person's click in the dashboard.
	who := dashapi.InitiatorHumanDashboard
	h.s.opts.LaunchCaller = func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) { return who, "" }
	post := func(body map[string]any, confirm bool) (int, map[string]any) {
		w := postAssess(t, h.s.handleSecurityAssessClose, closeE2EPath, body, confirm)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	if w := httptest.NewRecorder(); true {
		h.s.handleSecurityAssessClose(w, httptest.NewRequest(http.MethodGet, closeE2EPath, nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET: %d", w.Code)
		}
	}
	if code, _ := post(map[string]any{"run": id, "finding": "PT-01"}, false); code != http.StatusForbidden {
		t.Errorf("no confirm token: %d, want 403", code)
	}
	if code, out := post(map[string]any{"run": id, "finding": "no way"}, true); code != http.StatusBadRequest {
		t.Errorf("a bad finding id: %d %v", code, out)
	}
	if code, _ := post(map[string]any{"run": "ffffffffffffffff", "finding": "PT-01"}, true); code != http.StatusNotFound {
		t.Errorf("an unknown run: %d, want 404", code)
	}
	// A threat model run is not a pen test.
	code, out := post(map[string]any{"run": id, "finding": "PT-01"}, true)
	if code != http.StatusConflict || out["code"] != secassess.CloseRunNotReplayable {
		t.Errorf("a threat model run: %d %v, want 409 %s", code, out, secassess.CloseRunNotReplayable)
	}
	// An Observer-run job of the LLM red team is not closable from a replay either:
	// the replay says run_not_replayable for it, and so does this.
	apiRun := "aaaaaaaaaaaaaaaa"
	if _, err := h.runs.Record(secassesssvc.Run{
		ID: apiRun, Kind: string(secassess.LLMRedTeam), ProjectRootHash: h.hash, Contract: string(secassess.ContractPentest),
		EndedAt: time.Now().Add(-time.Minute).UTC(), Phase: secassesssvc.PhaseStarted,
		Runner: &secassesssvc.RunnerRecord{Phase: string(secassess.RunnerEnded)},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	code, out = post(map[string]any{"run": apiRun, "finding": "PT-01"}, true)
	if code != http.StatusConflict || out["code"] != secassess.CloseRunNotReplayable {
		t.Errorf("an Observer-run job: %d %v, want 409 %s", code, out, secassess.CloseRunNotReplayable)
	}
	if !strings.Contains(out["error"].(string), "Observer sent") {
		t.Errorf("the refusal does not say why: %v", out["error"])
	}

	// Who may close or reopen is the held-launch confirm rule. A process an agent
	// started is refused before the body is read, even for a run that is not
	// there, through the whole mux with the confirm token. A sender the daemon
	// could not place (the owner's browser under WSL2 is often one) and a person's
	// click pass that check; a build with no rule at all refuses everyone.
	l := newLLMRTHold(t, h)
	for _, route := range []struct{ path, agentCode string }{
		{closeE2EPath, codeCloseAgent},
		{"/api/security/assessments/reopen", codeReopenAgent},
	} {
		for _, c := range []struct {
			who, code string
			status    int
		}{
			{dashapi.InitiatorAgent, route.agentCode, http.StatusForbidden},
			{dashapi.InitiatorUnknown, "", http.StatusNotFound},        // the owner's browser under WSL2: passes; the run is not there
			{dashapi.InitiatorHumanDashboard, "", http.StatusNotFound}, // passes the check; the run is not there
		} {
			l.caller = c.who
			req := armLocalWrite(httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+route.path, strings.NewReader(`{"run":"ffffffffffffffff","finding":"PT-01"}`)))
			rec := httptest.NewRecorder()
			l.handler.ServeHTTP(rec, req)
			var refusal map[string]string
			_ = json.Unmarshal(rec.Body.Bytes(), &refusal)
			if rec.Code != c.status || refusal["code"] != c.code {
				t.Errorf("%s as %q: %d %s, want %d %q", route.path, c.who, rec.Code, rec.Body, c.status, c.code)
			}
		}
	}

	// With no rule in the build nobody passes, an agent's refusal keeps its own
	// code, and every other refusal says why and where to turn the check on: one
	// row per reason the dashboard reports for having no terminals.
	h.s.opts.MayConfirm = nil
	for _, c := range []struct {
		name, who, code string
		off             dashapi.LaunchOff
		words           []string
	}{
		{"agent, no rule", dashapi.InitiatorAgent, codeCloseAgent, dashapi.LaunchOffSwitch, nil},
		{"dashboard launch off", dashapi.InitiatorHumanDashboard, codeCallerCheckOff, dashapi.LaunchOffSwitch, []string{"terminals are off", "Settings > Session attach"}},
		{"terminals component off", dashapi.InitiatorHumanDashboard, codeCallerCheckOff, dashapi.LaunchOffComponent, []string{"Settings > Components"}},
		{"reason not reported", dashapi.InitiatorUnknown, codeCallerCheckOff, dashapi.LaunchOffUnknown, []string{"Settings > Session attach", "Settings > Components"}},
		{"build without terminals", dashapi.InitiatorHumanDashboard, codeCallerCheckUnbuilt, dashapi.LaunchOffNotBuilt, []string{"Nothing in this dashboard changes that"}},
		{"machine without a terminal backend", dashapi.InitiatorHumanDashboard, codeCallerCheckUnbuilt, dashapi.LaunchOffNoPTY, []string{"Nothing in this dashboard changes that"}},
	} {
		h.s.opts.LaunchOff = c.off
		l.caller = c.who
		req := armLocalWrite(httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+closeE2EPath, strings.NewReader(`{"run":"ffffffffffffffff","finding":"PT-01"}`)))
		rec := httptest.NewRecorder()
		l.handler.ServeHTTP(rec, req)
		var refusal map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &refusal)
		if rec.Code != http.StatusForbidden || refusal["code"] != c.code {
			t.Errorf("%s: %d %s, want 403 %q", c.name, rec.Code, rec.Body, c.code)
		}
		if c.words == nil {
			continue
		}
		for _, w := range append([]string{"cannot check who sent the request"}, c.words...) {
			if !strings.Contains(refusal["error"], w) {
				t.Errorf("%s: the words %q lack %q", c.name, refusal["error"], w)
			}
		}
	}
	if w := callerRefusedWords(closeVerb); !strings.Contains(w, "program inside a box") || !strings.Contains(w, "your own browser window") {
		t.Errorf("the words of a refused sender: %q", w)
	}
}

// TestFindingEventWords: the Findings drawer's History reads a close or reopen
// that rests on a replay or a newer test in plain words, built from the same
// parser the result view uses, and leaves any other detail to show as stored.
func TestFindingEventWords(t *testing.T) {
	rerun := store.SecClosedByRerunDetail("2ebb7b0bfb0d4cc0", "e3e89326b63baf77", "2026-12-16T03:24:28Z", store.SecSenderUnknown)
	replay := store.SecClosedByReplayDetail("1234abcd5678ef90", "e3e89326b63baf77", "2026-12-16T03:24:28Z", store.SecSenderPerson)
	for _, tc := range []struct {
		name, kind, detail, want string
	}{
		{"closed by a newer API access test", store.SecEventClosed, rerun, "a newer API access test did not find it (run 2ebb7b0b…)"},
		{"closed by a replay", store.SecEventClosed, replay, "one replay did not reproduce it (replay 1234abcd…)"},
		{"reopened after a newer test", store.SecEventReopened, store.SecReopenedAfterRerun + strings.TrimPrefix(rerun, store.SecClosedByRerun), "found again by a later test"},
		{"reopened after a replay", store.SecEventReopened, store.SecReopenedAfterReplay + strings.TrimPrefix(replay, store.SecClosedByReplay), "found again by a later test"},
		{"reopened by a person", store.SecEventReopened, store.SecReopenedByPrefix + store.SecSenderPerson, "from the dashboard"},
		{"reopened by a sender it could not place", store.SecEventReopened, store.SecReopenedByPrefix + store.SecSenderUnknown, "from the dashboard; Observer could not tell which program sent it"},
		{"another close reads as stored", store.SecEventClosed, store.SecClosedPackChanged, ""},
		{"another kind reads as stored", "status_changed", rerun, ""},
	} {
		if got := findingEventWords(tc.kind, tc.detail); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	// A short id is shown whole.
	if got := shortRunID("abc"); got != "abc" {
		t.Errorf("shortRunID(abc) = %q", got)
	}
}
