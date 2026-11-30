package dashboard

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/integration"
	"github.com/marmutapp/superbased-observer/internal/mcpregister"
)

// assistant_setup.go serves "Set up with my agent" (wave 4 lane
// W4-ASSIST-C, the setup assistant's node half): the developer's own coding
// agent, started in a dashboard terminal on a setup task that it answers
// with the Observer MCP tools. It reuses the "Fix with an agent" path: the
// New terminal dialog's task mode, a fresh terminal launch
// (startFreshTerminal) with the task typed in where the tool takes one, and
// every gate a New terminal launch passes.
//
//	GET  /api/setup/agent/plan    the task prompt, each terminal tool's task
//	                              seed and whether the Observer MCP is in its
//	                              config; mints the confirm token
//	POST /api/setup/agent/launch  the task, started in the home folder
//
// Owner-local. The launch refuses a tool whose config does not hold the
// Observer MCP (the agent would have nothing to set up with); adding it is
// the setup wizard's own one-consent write (POST /api/setup/mcp), never a
// side effect of this route. The folder is the server's choice (the home
// folder), never the client's.

// assistantSetupBodyMax caps the launch body.
const assistantSetupBodyMax = 16 << 10

// assistantSetupPrompt is the task the agent starts on.
const assistantSetupPrompt = "Help me set up superbased on this machine. Use the Observer MCP tools (the \"observer\" MCP server) to look at " +
	"what superbased sees here: which AI tools it captures, whether their hooks and proxy routes are in place, how this machine's " +
	"sessions, costs and cache look, and what the project guidance says. Then tell me, in plain words and in order, what to set up " +
	"next and why. Ask before you change any file or setting, and show me the exact command or change first."

// MCP states of a tool, on the wire.
const (
	assistantMCPRegistered    = "registered"
	assistantMCPNotRegistered = "not_registered"
	assistantMCPUnsupported   = "unsupported"
)

type assistantSetupToolJS struct {
	// MCP is registered, not_registered or unsupported (the tool takes no
	// MCP server, or its config cannot be read).
	MCP    string `json:"mcp"`
	Reason string `json:"reason,omitempty"`
}

type assistantSetupPlanJS struct {
	ConfirmToken string                          `json:"confirm_token"`
	Prompt       string                          `json:"prompt"`
	ProjectRoot  string                          `json:"project_root"`
	Seeds        map[string]string               `json:"seeds"`
	Tools        map[string]assistantSetupToolJS `json:"tools"`
}

type assistantSetupLaunchJS struct {
	terminalLaunchResponse
	Seeded bool   `json:"seeded"`
	Prompt string `json:"prompt,omitempty"`
}

// assistantSetupFolder is where the setup agent runs: the home folder.
func assistantSetupFolder() (string, error) { return os.UserHomeDir() }

// assistantMCPState reports, without writing anything (a dry run of the
// setup wizard's own registrar), whether tool's config holds the Observer
// MCP.
func (s *Server) assistantMCPState(tool string) assistantSetupToolJS {
	exe, err := os.Executable()
	if err != nil {
		return assistantSetupToolJS{MCP: assistantMCPUnsupported, Reason: "this dashboard cannot name its own binary"}
	}
	reg, err := mcpregister.NewRegistrar(mcpregister.RegisterOptions{
		BinaryPath: exe, DryRun: true, HomeDir: setupWizardHome, ConfigPath: s.registrationConfigPath(),
	})
	if err != nil {
		return assistantSetupToolJS{MCP: assistantMCPUnsupported, Reason: err.Error()}
	}
	res := reg.Register(tool)
	switch {
	case res.Skipped:
		return assistantSetupToolJS{MCP: assistantMCPUnsupported, Reason: res.SkipReason}
	case res.Error != nil:
		return assistantSetupToolJS{MCP: assistantMCPUnsupported, Reason: res.Error.Error()}
	case res.AlreadySet:
		return assistantSetupToolJS{MCP: assistantMCPRegistered}
	default:
		return assistantSetupToolJS{MCP: assistantMCPNotRegistered, Reason: "the Observer MCP is not in this tool's config yet"}
	}
}

// handleAssistantSetupPlan serves GET /api/setup/agent/plan.
func (s *Server) handleAssistantSetupPlan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	root, err := assistantSetupFolder()
	if err != nil {
		writeErr(w, err)
		return
	}
	out := assistantSetupPlanJS{
		ConfirmToken: setConfirmCookie(w, r), Prompt: assistantSetupPrompt, ProjectRoot: root,
		Seeds: map[string]string{}, Tools: map[string]assistantSetupToolJS{},
	}
	for _, t := range launchableTools() {
		out.Seeds[t] = integration.TaskSeedFor(t).Wire()
		out.Tools[t] = s.assistantMCPState(t)
	}
	writeJSON(w, out)
}

// handleAssistantSetupLaunch serves POST /api/setup/agent/launch.
func (s *Server) handleAssistantSetupLaunch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireJSONConfirm(w, r) {
		return
	}
	if s.opts.LaunchManager == nil {
		http.Error(w, "launch unavailable - this dashboard runs without the embedded-terminal launcher (run via `observer start`)", http.StatusServiceUnavailable)
		return
	}
	var body terminalLaunchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, assistantSetupBodyMax)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	// A setup task runs an agent in a terminal: never a GUI app, a plain
	// shell or a client-chosen folder.
	if k := strings.TrimSpace(body.Kind); k != "" && integration.LaunchKind(k) != integration.LaunchKindTerminal {
		http.Error(w, "a setup task starts a terminal agent", http.StatusBadRequest)
		return
	}
	if _, ok := launchSubcommand(body.Tool); !ok {
		http.Error(w, "tool "+body.Tool+" is not launchable in the embedded terminal", http.StatusBadRequest)
		return
	}
	if st := s.assistantMCPState(body.Tool); st.MCP != assistantMCPRegistered {
		http.Error(w, body.Tool+" does not have the Observer MCP yet, so it could not set anything up: add it under Settings, MCP, then try again", http.StatusConflict)
		return
	}
	if s.opts.TerminalFeatureGate != nil {
		if allowed, reason := s.opts.TerminalFeatureGate(body.Sandbox); !allowed {
			http.Error(w, reason, http.StatusForbidden)
			return
		}
	}
	root, err := assistantSetupFolder()
	if err != nil {
		writeErr(w, err)
		return
	}
	seeded := integration.TaskSeedFor(body.Tool).Seeds()
	prompt := ""
	if seeded {
		prompt = assistantSetupPrompt
	}
	body.Kind, body.ProjectRoot = "", root
	resp, ok := s.startFreshTerminal(w, r, body, prompt)
	if !ok {
		return
	}
	out := assistantSetupLaunchJS{terminalLaunchResponse: resp, Seeded: seeded}
	if !seeded {
		out.Prompt = assistantSetupPrompt
	}
	writeJSON(w, out)
	s.kickWatchRootsRefresh()
}
