package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// memAssistantConsole adds the hosts' assistant reports to the console
// fake.
type memAssistantConsole struct {
	*memConsoleStore
	reports []store.AssistantHostReport
}

func (m *memAssistantConsole) StaffAssistantHostReports(context.Context) ([]store.AssistantHostReport, error) {
	return append([]store.AssistantHostReport{}, m.reports...), nil
}

// assistantHostReport is a host with anthropic usable, groq keyless, pi
// served with three efforts and codex not served.
func assistantHostReport(id string, at time.Time) store.AssistantHostReport {
	return store.AssistantHostReport{
		HostID: id, ReportedAt: at, Digest: strings.Repeat("a", 64),
		Report: pc.AssistantReport{
			ConfigEnabled: true, InForceUsable: true,
			InForce: pc.AssistantChoice{Enabled: true, Provider: "anthropic", Model: "claude-haiku-5-5", Effort: "high", Harness: "pi"},
			Providers: []pc.AssistantProviderStatus{
				{ID: "anthropic", Kind: "anthropic", Usable: true},
				{ID: "groq", Kind: "openai_compatible", Reason: pc.ReasonNoKey},
			},
			Harnesses: []pc.AssistantHarnessStatus{
				{ID: "pi", Usable: true, ProviderKinds: []string{"anthropic", "openai_compatible"}, Efforts: []string{"low", "medium", "high"}},
				{ID: "codex", Reason: pc.ReasonNotServed},
			},
		},
	}
}

// TestStaffAssistantControl: the read marks each provider and harness by
// the fresh hosts' reports and lists the priced models; a save naming a
// choice some fresh host cannot serve is refused in words naming the host;
// a usable one is stored; the issue check holds a changed pair until every
// host's probe confirmed it.
func TestStaffAssistantControl(t *testing.T) {
	t.Parallel()
	h := newStaffHarness(t, StaffTestVerifier{}, "")
	now := h.clock.Now()
	cs := &memAssistantConsole{
		memConsoleStore: &memConsoleStore{memStaffStore: h.mem},
		reports: []store.AssistantHostReport{
			assistantHostReport("host-1", now.Add(-time.Hour)),
			// A host whose config leaves the assistant off binds nothing (a
			// stale one that runs it is a problem until it is removed from
			// the host directory: availcompose's
			// TestAssistantHostProblemsNeedsAHost).
			func() store.AssistantHostReport {
				r := assistantHostReport("host-old", now.Add(-30*time.Hour))
				r.Report.ConfigEnabled = false
				r.Report.Harnesses = nil
				return r
			}(),
		},
	}
	h.srv.staff.db = cs
	auth := NewStaffTestAuthenticator(11)
	h.register(staffTestOps, staffauth.RoleOps, auth)
	sess, csrf := h.signIn(staffTestOps, auth, nil)

	rec := h.do(staffReq{method: "GET", path: "/staff/api/assistant", cookies: []*http.Cookie{sess}})
	if rec.Code != http.StatusOK {
		t.Fatalf("read = %d %s", rec.Code, rec.Body)
	}
	var view staffAssistantView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.FreshHosts != 1 || len(view.Hosts) != 2 || len(view.Models) == 0 {
		t.Fatalf("view hosts %d/%d models %d", view.FreshHosts, len(view.Hosts), len(view.Models))
	}
	byProvider := map[string]staffAssistantProvider{}
	for _, p := range view.Providers {
		byProvider[p.ID] = p
	}
	if byProvider["anthropic"].UsableHosts != 1 || byProvider["groq"].UsableHosts != 0 ||
		!strings.Contains(byProvider["groq"].Reasons["host-1"], "no key") {
		t.Fatalf("providers %+v", view.Providers)
	}
	// Operator ruling 2026-12-01: a provider other than Anthropic carries a
	// plain warning naming the company and location the member-facing
	// disclosure gives (assistantsetup's table), for staff to check.
	if w := byProvider["anthropic"].Warning; w != "" {
		t.Fatalf("anthropic carries a warning %q", w)
	}
	if w := byProvider["groq"].Warning; !strings.Contains(w, "Groq, Inc.") || !strings.Contains(w, "United States") || !strings.Contains(w, "disclosure") {
		t.Fatalf("groq warning %q", w)
	}
	for _, p := range view.Providers {
		if p.ID != "anthropic" && p.Warning == "" {
			t.Fatalf("provider %s carries no disclosure warning", p.ID)
		}
	}
	for _, hr := range view.Harnesses {
		if hr.ID == "codex" && (hr.UsableHosts != 0 || hr.Reasons["host-1"] == "") {
			t.Fatalf("codex %+v", hr)
		}
		if hr.ID == "pi" && (hr.UsableHosts != 1 || len(hr.Efforts) != 3) {
			t.Fatalf("pi %+v", hr)
		}
		// The console's claude-code warning comes from the server's menu
		// (operator ruling 2026-11-30), so webcloud keeps no copy of it.
		if (hr.ID == "claude-code") != (hr.Warning != "") {
			t.Fatalf("harness %s warning %q: only claude-code carries one", hr.ID, hr.Warning)
		}
	}

	put := func(value map[string]any) *http.Response {
		r := h.do(staffReq{
			method: "PUT", path: "/staff/api/availability/assistant/platform", cookies: []*http.Cookie{sess},
			headers: map[string]string{headerStaffCSRF: csrf}, body: map[string]any{"value": value, "reason": "assistant choice"},
		})
		return r.Result()
	}
	if res := put(map[string]any{"provider": "groq", "model": "llama-3.3-70b-versatile"}); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("keyless provider save = %d", res.StatusCode)
	}
	bad := h.do(staffReq{
		method: "PUT", path: "/staff/api/availability/assistant/platform", cookies: []*http.Cookie{sess},
		headers: map[string]string{headerStaffCSRF: csrf}, body: map[string]any{"value": map[string]any{"harness": "codex"}, "reason": "assistant choice"},
	})
	if bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), "host host-1") || strings.Contains(bad.Body.String(), "host-old") {
		t.Fatalf("unserved harness save = %d %s", bad.Code, bad.Body)
	}
	if res := put(map[string]any{"enabled": false, "harness": "codex"}); res.StatusCode != http.StatusOK {
		t.Fatalf("kill switch save = %d", res.StatusCode)
	}
	if res := put(map[string]any{"provider": "anthropic", "model": "claude-haiku-5-5", "harness": "pi", "effort": "medium"}); res.StatusCode != http.StatusOK {
		t.Fatalf("usable save = %d", res.StatusCode)
	}

	// The issue check: the pair is not yet probed, then probed and served.
	enabled := true
	next := &pc.AvailabilityBody{Assistant: &pc.AssistantAvailability{Enabled: &enabled, Provider: ptr("anthropic"), Model: ptr("claude-haiku-5-5"), Harness: ptr("pi")}}
	problems, err := h.srv.assistantIssueProblems(context.Background(), nil, next)
	if err != nil || len(problems) != 1 || !strings.Contains(problems[0], "has not yet checked") {
		t.Fatalf("unprobed issue problems %q: %v", problems, err)
	}
	cs.reports[0].Probe = &store.AssistantProbeRecord{Provider: "anthropic", Model: "claude-haiku-5-5", Served: true, At: now}
	if problems, err := h.srv.assistantIssueProblems(context.Background(), nil, next); err != nil || len(problems) != 0 {
		t.Fatalf("probed issue problems %q: %v", problems, err)
	}
	// An unchanged choice is never held, whatever the hosts say.
	cs.reports[0].Probe = nil
	if problems, _ := h.srv.assistantIssueProblems(context.Background(), next, next); len(problems) != 0 {
		t.Fatalf("unchanged choice held: %q", problems)
	}
}

func ptr(s string) *string { return &s }

// TestStaffAssistantNeedsTheReportsSeam: a console store without the
// reports answers the read not_available, turns the feature off and holds
// a changed choice at issue.
func TestStaffAssistantNeedsTheReportsSeam(t *testing.T) {
	t.Parallel()
	h, _, sess := consoleHarness(t, staffauth.RoleSupport)
	if rec := h.do(staffReq{method: "GET", path: "/staff/api/assistant", cookies: []*http.Cookie{sess}}); rec.Code != http.StatusNotImplemented {
		t.Fatalf("read = %d %s", rec.Code, rec.Body)
	}
	rec := h.do(staffReq{method: "GET", path: "/staff/api/features", cookies: []*http.Cookie{sess}})
	if !strings.Contains(rec.Body.String(), `"assistant_hosts":false`) {
		t.Fatalf("features %s", rec.Body)
	}
	next := &pc.AvailabilityBody{Assistant: &pc.AssistantAvailability{Model: ptr("claude-haiku-5-5")}}
	if problems, err := h.srv.assistantIssueProblems(context.Background(), nil, next); err != nil || len(problems) != 1 {
		t.Fatalf("problems %q: %v", problems, err)
	}
}
