package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// "Set up with my agent" (lane W4-ASSIST-C): the plan reports each tool's
// Observer MCP state without writing anything; the launch starts only a tool
// that holds the Observer MCP, in the home folder (never the client's), with
// the setup task typed in where the tool takes one.

func getAssistantPlan(t *testing.T, s *Server) assistantSetupPlanJS {
	t.Helper()
	w := httptest.NewRecorder()
	s.handleAssistantSetupPlan(w, httptest.NewRequest(http.MethodGet, "/api/setup/agent/plan", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("plan: %d %s", w.Code, w.Body)
	}
	var p assistantSetupPlanJS
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func postAssistantLaunch(t *testing.T, s *Server, body map[string]any, confirm bool) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, "/api/setup/agent/launch", bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	if confirm {
		r.Header.Set(remoteConfirmHeader, "tok")
		r.AddCookie(&http.Cookie{Name: remoteConfirmCookie, Value: "tok"})
	}
	w := httptest.NewRecorder()
	s.handleAssistantSetupLaunch(w, r)
	return w
}

func TestAssistantSetupPlanAndLaunch(t *testing.T) {
	s, home := wizardTestServer(t)
	lm := &fakeLaunchManager{}
	s.opts.LaunchManager = lm

	plan := getAssistantPlan(t, s)
	if plan.ConfirmToken == "" || !strings.Contains(plan.Prompt, "Observer MCP") || plan.Seeds["claude-code"] == "" {
		t.Fatalf("plan = %+v", plan)
	}
	if got := plan.Tools["claude-code"].MCP; got != assistantMCPNotRegistered {
		t.Fatalf("claude-code before the MCP is added: %q, want not_registered", got)
	}
	if entries, _ := os.ReadDir(home + "/.claude"); len(entries) != 0 {
		t.Fatalf("the plan wrote into the tool's config: %v", entries)
	}

	// Without the Observer MCP the agent could set nothing up: refused, the
	// launcher never reached.
	if w := postAssistantLaunch(t, s, map[string]any{"tool": "claude-code"}, true); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "Observer MCP") {
		t.Fatalf("launch without the MCP: %d %s", w.Code, w.Body)
	}
	if lm.lastFreshSpec.Tool != "" {
		t.Fatalf("launcher reached: %+v", lm.lastFreshSpec)
	}

	// The wizard's own write adds it; the plan then reads it, and the launch
	// starts claude-code in the home folder on the setup task.
	if rr := wizardPost(t, s, "/api/setup/mcp", `{"tool":"claude-code"}`); rr.Code != http.StatusOK {
		t.Fatalf("add the MCP: %d %s", rr.Code, rr.Body)
	}
	if got := getAssistantPlan(t, s).Tools["claude-code"].MCP; got != assistantMCPRegistered {
		t.Fatalf("claude-code after the MCP is added: %q", got)
	}
	w := postAssistantLaunch(t, s, map[string]any{"tool": "claude-code", "project_root": "/elsewhere"}, true)
	if w.Code != http.StatusOK {
		t.Fatalf("launch: %d %s", w.Code, w.Body)
	}
	var out assistantSetupLaunchJS
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	want, _ := os.UserHomeDir()
	spec := lm.lastFreshSpec
	if !out.Seeded || out.Prompt != "" || spec.Tool != "claude-code" || spec.ProjectRoot != want || spec.TaskPrompt != assistantSetupPrompt || spec.Shell {
		t.Fatalf("response %+v spec %+v (the folder is the server's, the task typed in)", out, spec)
	}
}

func TestAssistantSetupLaunchRefusals(t *testing.T) {
	s, _ := wizardTestServer(t)
	lm := &fakeLaunchManager{}
	s.opts.LaunchManager = lm
	for _, tc := range []struct {
		name    string
		body    map[string]any
		confirm bool
		code    int
	}{
		{"no confirm token", map[string]any{"tool": "claude-code"}, false, http.StatusForbidden},
		{"gui kind", map[string]any{"tool": "claude-code", "kind": "gui"}, true, http.StatusBadRequest},
		{"plain shell", map[string]any{"tool": "shell"}, true, http.StatusBadRequest},
		{"unknown tool", map[string]any{"tool": "nope"}, true, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lm.lastFreshSpec = FreshLaunchSpec{}
			if w := postAssistantLaunch(t, s, tc.body, tc.confirm); w.Code != tc.code {
				t.Fatalf("code %d, want %d (%s)", w.Code, tc.code, w.Body)
			}
			if lm.lastFreshSpec.Tool != "" {
				t.Fatalf("launcher reached: %+v", lm.lastFreshSpec)
			}
		})
	}
}
