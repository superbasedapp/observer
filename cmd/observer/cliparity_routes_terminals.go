//go:build !sbo_omit_terminals

package main

import (
	"net/http"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/attachsock"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_terminals.go: the T18.3 routes of `terminals stop` and
// `workspaces ls|rm` (cliparity_routes.go), for the Terminals page.
//
// The stop goes through controlCall, the seam `observer terminals stop`
// dials: the daemon's attach control endpoint and launchControl.StopRun, so
// the run's end records cli_stop exactly as the verb's does.

func init() { cliTwinRouteFuncs = append(cliTwinRouteFuncs, terminalsCLITwinRoutes) }

func terminalsCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	sec := dashapi.Section("terminals")
	return []dashapi.ExtraRoute{
		env.route("POST /api/terminal/runs/stop", "terminals stop", sec, env.terminalStopHandler),
		env.route("GET /api/terminal/workspaces", "workspaces ls", sec, env.workspacesListHandler),
		env.route("POST /api/terminal/workspaces/rm", "workspaces rm", sec, env.workspacesRemoveHandler),
	}
}

// terminalStopBody names the run: its run id, a unique run-id prefix of at
// least 6 characters, or its terminal handle (the verb's <run>).
type terminalStopBody struct {
	Run string `json:"run"`
}

// controlErrStatus maps a control refusal code onto an HTTP status.
func controlErrStatus(code string) int {
	switch code {
	case attachsock.CodeNotFound:
		return http.StatusNotFound
	case attachsock.CodeAmbiguousRun:
		return http.StatusBadRequest
	case attachsock.CodeNotStoppable, attachsock.CodeBusy:
		return http.StatusConflict
	case codeDaemonUnreachable, codeDaemonTooOld, codeDaemonUnverified, attachsock.CodeUnsupported:
		return http.StatusServiceUnavailable
	}
	return http.StatusBadGateway
}

func (env cliTwinEnv) terminalStopHandler(w http.ResponseWriter, r *http.Request) {
	var body terminalStopBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	run := strings.TrimSpace(body.Run)
	if run == "" {
		cliTwinError(w, http.StatusBadRequest, "run is required")
		return
	}
	res, err := controlCall(r.Context(), env.ConfigPath, attachsock.ControlRequest{Op: "stop", Run: run})
	if err != nil {
		code, msg := classifyControlErr(err)
		cliTwinJSON(w, controlErrStatus(code), map[string]string{"error": msg, "code": code})
		return
	}
	cliTwinOK(w, map[string]any{"run": res.Run})
}

func (env cliTwinEnv) workspacesListHandler(w http.ResponseWriter, _ *http.Request) {
	root, err := workspacesRoot(env.ConfigPath)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ws, repos, err := managedWorkspaces(root)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{"root": root, "workspaces": ws, "return_repos": repos})
}

// workspaceRemoveBody is `workspaces rm <id>`.
type workspaceRemoveBody struct {
	ID string `json:"id"`
}

func (env cliTwinEnv) workspacesRemoveHandler(w http.ResponseWriter, r *http.Request) {
	var body workspaceRemoveBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	root, err := workspacesRoot(env.ConfigPath)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := removeManagedWorkspace(root, body.ID); err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "no workspace with id") {
			status = http.StatusNotFound
		}
		cliTwinError(w, status, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{"removed": strings.TrimSpace(body.ID)})
}
