//go:build !sbo_omit_archive

package main

import (
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_archive.go: the T18.3 routes of `archive status` and
// `archive rehydrate` (cliparity_routes.go), for Settings > Storage.

func init() { cliTwinRouteFuncs = append(cliTwinRouteFuncs, archiveCLITwinRoutes) }

func archiveCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	sec := dashapi.Section("settings")
	return []dashapi.ExtraRoute{
		env.route("GET /api/storage/archive/status", "archive status", sec, env.archiveStatusHandler),
		env.route("POST /api/storage/archive/rehydrate", "archive rehydrate", sec, env.archiveRehydrateHandler),
	}
}

func (env cliTwinEnv) archiveStatusHandler(w http.ResponseWriter, r *http.Request) {
	if env.DB == nil {
		cliTwinError(w, http.StatusServiceUnavailable, "no database")
		return
	}
	cfg, err := env.config()
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, "load config: "+err.Error())
		return
	}
	rep, err := buildArchiveStatus(r.Context(), cfg, env.DB)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, rep)
}

// archiveRehydrateBody is `archive rehydrate <project-path>`.
type archiveRehydrateBody struct {
	Project string `json:"project"`
}

func (env cliTwinEnv) archiveRehydrateHandler(w http.ResponseWriter, r *http.Request) {
	var body archiveRehydrateBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	project := strings.TrimSpace(body.Project)
	if project == "" || !filepath.IsAbs(project) {
		cliTwinError(w, http.StatusBadRequest, "project must be an absolute path")
		return
	}
	project = filepath.Clean(project)
	if env.DB == nil {
		cliTwinError(w, http.StatusServiceUnavailable, "no database")
		return
	}
	cfg, err := env.config()
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, "load config: "+err.Error())
		return
	}
	out, err := archiveRehydrate(r.Context(), cfg, env.DB, project)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp := map[string]any{
		"project":       project,
		"result":        out.Result.String(),
		"rows_restored": out.RowsRestored,
		"reason":        out.Reason,
	}
	if out.Marker.LastIndexedAt > 0 {
		resp["last_indexed"] = time.Unix(out.Marker.LastIndexedAt, 0).UTC().Format("2006-01-02")
	}
	cliTwinOK(w, resp)
}
