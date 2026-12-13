//go:build !sbo_omit_security

package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// credSentinel is the value the test saves; no answer of the route, plan or
// launch may carry it.
const credSentinel = "SENTINEL-DASH-CRED-7d4a19c0e5b3"

// credRoute sends one request of the credential route with the confirm token.
func credRoute(t *testing.T, h *relaxHarness, method string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, "/api/security/assessments/llmrt-credential", bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(remoteConfirmHeader, "tok")
	r.AddCookie(&http.Cookie{Name: remoteConfirmCookie, Value: "tok"})
	w := httptest.NewRecorder()
	h.s.handleSecurityAssessLLMRTCredential(w, r)
	return w
}

// TestLLMRTCredentialIsSavedForTheTargetAndNeverEchoed: a credential is saved for
// the app lane the rules accepted, the plan says "saved" with the kind and nothing
// more, the launch hands the run only the slot, a save for an address the run may
// not send to is refused, and clearing takes it away. No answer holds the value.
func TestLLMRTCredentialIsSavedForTheTargetAndNeverEchoed(t *testing.T) {
	h, f := llmrtHarness(t, "")
	kept := map[string]dashapi.LLMRTCredential{}
	f.facts.CredentialKind = func(slot string) string { return kept[slot].Kind }
	seam := h.s.opts.LLMRT
	seam.SaveCredential = func(slot string, c dashapi.LLMRTCredential) error { kept[slot] = c; return nil }
	seam.ClearCredential = func(slot string) error { delete(kept, slot); return nil }

	lane := map[string]any{"target": "app_lane", "lane": "support-bot", "service": "support-bot", "model": "mock-1"}
	save := map[string]any{"project": h.hash, "request": lane, "credential": map[string]any{"kind": "bearer", "secret": credSentinel}}

	if p := h.llmrtPlan(llmrtLaneQuery); !p.OK || !p.LLMRT.Credential.Applies || p.LLMRT.Credential.Saved != "" || len(p.LLMRT.Credential.Kinds) != 3 {
		t.Fatalf("plan before: %+v", p.LLMRT.Credential)
	}
	w := credRoute(t, h, http.MethodPut, save)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), credSentinel) || !strings.Contains(w.Body.String(), `"saved"`) {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	if len(kept) != 1 {
		t.Fatalf("kept %d credentials, want 1", len(kept))
	}
	for _, c := range kept {
		if c.Secret != credSentinel || c.Origin != "http://127.0.0.1:8820" {
			t.Errorf("the keychain got %v for origin %q", c, c.Origin)
		}
	}

	p := h.llmrtPlan(llmrtLaneQuery)
	blob, _ := json.Marshal(p)
	if !p.OK || p.LLMRT.Credential.Saved != "bearer" || !p.LLMRT.Credential.Used || strings.Contains(string(blob), credSentinel) {
		t.Fatalf("plan after: %+v", p.LLMRT.Credential)
	}
	if left := h.llmrtPlan(llmrtLaneQuery + "&no_credential=1"); left.LLMRT.Credential.Used || left.LLMRT.Credential.Saved != "bearer" {
		t.Errorf("a plan that leaves it out: %+v", left.LLMRT.Credential)
	}

	// The launch hands the sender the slot and no value.
	code, _ := h.llmrtLaunch("0123456789abcdef", laneLaunch(nil))
	if code != http.StatusOK {
		t.Fatalf("launch: %d", code)
	}
	h.llmrtWait()
	if f.count() == 0 {
		t.Fatal("the run sent nothing")
	}
	f.mu.Lock()
	for _, c := range f.calls {
		if c.CredSlot == "" || c.KeyEnv != "" || strings.Contains(string(c.Body), credSentinel) {
			t.Errorf("a request of the run: slot %q key %q", c.CredSlot, c.KeyEnv)
		}
	}
	f.mu.Unlock()

	// An address the run may not send to cannot take a credential, and nothing is kept for it.
	before := len(kept)
	off := map[string]any{
		"project": h.hash, "request": map[string]any{"target": "gateway_app_key", "address": "https://gw.example.org", "service": "s", "model": "m"},
		"credential": map[string]any{"kind": "bearer", "secret": credSentinel},
	}
	if w := credRoute(t, h, http.MethodPut, off); w.Code != http.StatusConflict || len(kept) != before || strings.Contains(w.Body.String(), credSentinel) {
		t.Errorf("a save for a host that is not allowed: %d %s (kept %d)", w.Code, w.Body.String(), len(kept))
	}
	// A value the rules refuse is refused with a sentence that does not repeat it.
	bad := map[string]any{"project": h.hash, "request": lane, "credential": map[string]any{"kind": "header", "header": "Host", "secret": credSentinel}}
	if w := credRoute(t, h, http.MethodPut, bad); w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), credSentinel) {
		t.Errorf("a reserved header name: %d %s", w.Code, w.Body.String())
	}

	if w := credRoute(t, h, http.MethodDelete, map[string]any{"project": h.hash, "request": lane}); w.Code != http.StatusOK || len(kept) != 0 {
		t.Errorf("clear: %d, %d kept", w.Code, len(kept))
	}
	if p := h.llmrtPlan(llmrtLaneQuery); p.LLMRT.Credential.Saved != "" || p.LLMRT.Credential.Used {
		t.Errorf("plan after clear: %+v", p.LLMRT.Credential)
	}
}
