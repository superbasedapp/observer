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

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// TestSecondPassRouteIsHeldForAnAgent pins SA-3: the second pass is paid, so an
// agent's request for it is held for a person like a launch is. The request,
// posted through the whole handler as an agent, answers 202 confirm_required and
// types nothing; the card is in Observer's own words and carries the plan's cost
// line; a request for a run Observer does not know is refused and held for
// nothing; and a person's confirm replays the request and types the task.
func TestSecondPassRouteIsHeldForAnAgent(t *testing.T) {
	h, tm := secondPassHarness(t, "")
	id := h.launchPentest()
	h.writeFirstPass(id)
	pending := newFakePending()
	caller := dashapi.InitiatorAgent
	h.s.opts.PendingLaunches = pending
	h.s.opts.LaunchCaller = func(context.Context, netip.AddrPort, netip.AddrPort) (string, string) {
		return caller, "sess-parent"
	}
	handler := h.s.Handler()
	post := func(path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := armLocalWrite(httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+path, strings.NewReader(body)))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	typed := func() int {
		tm.mu.Lock()
		defer tm.mu.Unlock()
		return len(tm.written)
	}
	const path = "/api/security/assessments/second-pass"

	rec := post(path, `{"run":"`+id+`"}`)
	var resp struct {
		Code    string                `json:"code"`
		Pending dashapi.PendingLaunch `json:"pending"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if rec.Code != http.StatusAccepted || resp.Code != dashapi.PendingCodeConfirmRequired || resp.Pending.ID == "" {
		t.Fatalf("an agent's request = %d %s, want 202 confirm_required", rec.Code, rec.Body)
	}
	if typed() != 0 {
		t.Fatalf("the held request typed into the terminal: %v", tm.written)
	}
	if run, _ := h.runs.Get(id); run.SecondPass != nil {
		t.Fatalf("the held request recorded a second pass: %+v", run.SecondPass)
	}
	card := resp.Pending
	if card.Tool != "" || card.Sandbox != "" || card.Initiator != dashapi.InitiatorAgent {
		t.Errorf("a second pass starts no agent and no box, yet the card names one: %+v", card)
	}
	rows := map[string]string{}
	for _, d := range card.Details {
		rows[d.Label] = d.Value
	}
	for _, want := range []string{"What runs", "Run", "Project", "Cost", "Limits"} {
		if _, ok := rows[want]; !ok {
			t.Errorf("the card has no %q row: %+v", want, card.Details)
		}
	}
	if rows["Run"] != id || !strings.Contains(rows["Cost"], secassess.SecondPassCostWords()) {
		t.Errorf("the card does not carry the run and the plan's cost line: %+v", rows)
	}

	// A run Observer does not know is refused and held for nothing.
	before := len(pending.List())
	if rec := post(path, `{"run":"ffffffffffffffff"}`); rec.Code != http.StatusNotFound || len(pending.List()) != before {
		t.Errorf("an unknown run = %d, %d holds (was %d)", rec.Code, len(pending.List()), before)
	}

	// A person's confirm replays the request: the task is typed and recorded.
	caller = "human_dashboard"
	conf := armLocalWrite(httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/terminal/pending/"+card.ID+"/confirm", strings.NewReader(`{}`)))
	crec := httptest.NewRecorder()
	handler.ServeHTTP(crec, conf)
	if crec.Code != http.StatusOK {
		t.Fatalf("the person's confirm = %d %s", crec.Code, crec.Body)
	}
	if typed() == 0 {
		t.Fatalf("the confirmed second pass typed nothing")
	}
	if run, _ := h.runs.Get(id); run.SecondPass == nil || run.SecondPass.State != secassess.SecondPassRan {
		t.Fatalf("the confirmed second pass was not recorded: %+v", run.SecondPass)
	}
}
