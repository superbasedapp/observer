//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secfix"
)

// security_reasonfix.go serves the terminal of a reason's fix (the "no dead ends"
// rule, internal/secfix): a terminal on this machine running the person's own
// shell, with the fix's command typed in by the page and never run. The
// command is looked up again from the table by the reason's code, the
// provider and the host; the page's text is never typed. A person's click
// only: owner-local, the confirm token, and guard rule R-165 keeps an agent
// off the route.

// reasonFixBodyMax bounds a POST body.
const reasonFixBodyMax = 4 << 10

// handleSecurityFixTerminal serves POST /api/security/fix/terminal.
func (s *Server) handleSecurityFixTerminal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireConfirmToken(w, r) {
		return
	}
	var req dashapi.FixTerminalRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, reasonFixBodyMax)).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad_body", "detail": err.Error()})
		return
	}
	p := secfix.Params{ProviderID: req.Provider, Profile: req.Profile, LocalEndpoint: req.LocalEndpoint, Host: req.Host}
	if exe, err := os.Executable(); err == nil {
		p.Observer = exe
	}
	text, label, ok := secfix.TerminalText(secfix.Surface(req.Surface), req.Code, p, runtime.GOOS, runtime.GOARCH)
	if !ok {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "no_command", "detail": "this reason has no terminal step on this machine"})
		return
	}
	if s.opts.LaunchManager == nil {
		// Terminals are not in this build: the page shows the command to
		// copy into the person's own terminal instead.
		writeJSONStatus(w, http.StatusConflict, map[string]string{
			"error": "no_terminal", "command": text,
			"detail": "terminals are not in this build: copy the command into a terminal of your own",
		})
		return
	}
	if s.opts.TerminalFeatureGate != nil {
		if allowed, reason := s.opts.TerminalFeatureGate(false); !allowed {
			writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "no_terminal", "command": text, "detail": reason})
			return
		}
	}
	handle, err := s.opts.LaunchManager.CreateSetup(SetupSpec{Argv: fixShellArgv(), Label: "fix:" + req.Surface + ":" + req.Code})
	if err != nil {
		if errors.Is(err, ErrLaunchSetupOpen) {
			writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "busy", "detail": "that terminal is already open"})
			return
		}
		writeSetupSpawnErr(w, err)
		return
	}
	writeJSON(w, dashapi.FixTerminal{Token: handle, Label: label, Text: text})
}

// fixShellArgv is the person's own interactive shell.
func fixShellArgv() []string {
	if runtime.GOOS == "windows" {
		return []string{"powershell.exe", "-NoLogo"}
	}
	if sh := os.Getenv("SHELL"); sh != "" && filepath.IsAbs(sh) {
		// SHELL is the person's own login shell, absolute, only checked
		// that it exists before the terminal starts it.
		if fi, err := os.Stat(sh); err == nil && !fi.IsDir() { //nolint:gosec // G703: the person's own $SHELL, not request input
			return []string{sh, "-i"}
		}
	}
	for _, sh := range []string{"/bin/bash", "/bin/sh"} {
		if _, err := os.Stat(sh); err == nil {
			return []string{sh, "-i"}
		}
	}
	return []string{"/bin/sh", "-i"}
}
