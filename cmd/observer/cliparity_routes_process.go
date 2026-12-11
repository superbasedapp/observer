//go:build !sbo_omit_processobs

package main

import (
	"bytes"
	"net/http"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_process.go: the T18.3 routes of `process status`,
// `process stats` and `process compact` (cliparity_routes.go), for the
// Settings process capture card.

func init() { cliTwinRouteFuncs = append(cliTwinRouteFuncs, processCLITwinRoutes) }

func processCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	sec := dashapi.Section("settings")
	return []dashapi.ExtraRoute{
		env.route("GET /api/process/status", "process status", sec, env.processStatusHandler),
		env.route("GET /api/process/stats", "process stats", sec, env.processStatsHandler),
		env.route("POST /api/process/compact", "process compact", sec, env.processCompactHandler),
	}
}

func (env cliTwinEnv) processStatusHandler(w http.ResponseWriter, r *http.Request) {
	st, ok := env.store(w)
	if !ok {
		return
	}
	cfg, err := env.config()
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, "load config: "+err.Error())
		return
	}
	ps, err := buildProcessStatus(r.Context(), cfg, st)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, ps.payload())
}

// processStatsHandler is `process stats [--session ID] [--limit N]`.
func (env cliTwinEnv) processStatsHandler(w http.ResponseWriter, r *http.Request) {
	st, ok := env.store(w)
	if !ok {
		return
	}
	limit, err := mcpAuditLimit(r, defaultStatsSessions)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg, err := env.config()
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, "load config: "+err.Error())
		return
	}
	rep, err := buildProcessStats(r.Context(), st, cfg.Observer.Process.Capture.CaptureConfig(), strings.TrimSpace(r.URL.Query().Get("session")), limit)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, rep)
}

// processCompactBody is `process compact [--session ID] [--before D] [--dry-run]`.
type processCompactBody struct {
	SessionID string `json:"session_id,omitempty"`
	Before    string `json:"before,omitempty"`
	DryRun    bool   `json:"dry_run"`
}

// processCompactHandler runs runProcessCompact and answers its summary and
// the lines the verb prints. A session the protected-run guard refused is
// reported in the output and error, after the others were compacted.
func (env cliTwinEnv) processCompactHandler(w http.ResponseWriter, r *http.Request) {
	var body processCompactBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	opts := processCompactOptions{SessionID: strings.TrimSpace(body.SessionID), DryRun: body.DryRun, Now: time.Now()}
	if b := strings.TrimSpace(body.Before); b != "" {
		t, err := parseCompactBefore(b)
		if err != nil {
			cliTwinError(w, http.StatusBadRequest, err.Error())
			return
		}
		opts.Before = t
	}
	st, ok := env.store(w)
	if !ok {
		return
	}
	cfg, err := env.config()
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, "load config: "+err.Error())
		return
	}
	var out bytes.Buffer
	sum, err := runProcessCompact(r.Context(), st, cfg.Observer.Process.Capture.CaptureConfig(), opts, &out)
	resp := map[string]any{"summary": sum, "output": out.String(), "dry_run": opts.DryRun}
	if err != nil {
		resp["error"] = err.Error()
		status := http.StatusInternalServerError
		if sum.Considered == 0 && !cfg.Observer.Process.Capture.CaptureConfig().Enabled {
			status = http.StatusConflict // the capture limits are off
		}
		cliTwinJSON(w, status, resp)
		return
	}
	cliTwinOK(w, resp)
}
