//go:build !sbo_omit_codeintel

package main

import (
	"net/http"
	"path/filepath"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_codeintel.go: the T18.3 routes of `index status`, `index
// delete` and `index ignore` (cliparity_routes.go), for the Settings code
// index card. A path must be absolute: the daemon's working directory means
// nothing to the page.

func init() { cliTwinRouteFuncs = append(cliTwinRouteFuncs, codeIntelCLITwinRoutes) }

func codeIntelCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	sec := dashapi.Section("settings")
	return []dashapi.ExtraRoute{
		env.route("GET /api/codeintel/index/status", "index status", sec, env.indexStatusHandler),
		env.route("POST /api/codeintel/index/delete", "index delete", sec, env.indexDeleteHandler),
		env.route("POST /api/codeintel/index/ignore", "index ignore", sec, env.indexIgnoreHandler),
	}
}

func (env cliTwinEnv) indexStatusHandler(w http.ResponseWriter, r *http.Request) {
	st, ok := env.store(w)
	if !ok {
		return
	}
	rep, err := codeIntelIndexStatus(r.Context(), st)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, rep)
}

// indexPathBody is the delete and ignore body.
type indexPathBody struct {
	Path      string `json:"path"`
	Recursive bool   `json:"recursive,omitempty"`
}

// absIndexPath reads an absolute path and resolves its project root, as the
// verbs resolve their argument.
func absIndexPath(w http.ResponseWriter, p string) (string, bool) {
	p = strings.TrimSpace(p)
	if p == "" || !filepath.IsAbs(p) {
		cliTwinError(w, http.StatusBadRequest, "path must be an absolute path")
		return "", false
	}
	return resolveProjectRoot(p), true
}

func (env cliTwinEnv) indexDeleteHandler(w http.ResponseWriter, r *http.Request) {
	var body indexPathBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	project, ok := absIndexPath(w, body.Path)
	if !ok {
		return
	}
	st, ok := env.store(w)
	if !ok {
		return
	}
	deleted, err := codeIntelIndexDelete(r.Context(), st, project, body.Recursive)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{"project": project, "deleted": deleted})
}

func (env cliTwinEnv) indexIgnoreHandler(w http.ResponseWriter, r *http.Request) {
	var body indexPathBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	root, ok := absIndexPath(w, body.Path)
	if !ok {
		return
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
	res, err := codeIntelIgnore(r.Context(), cfg, st, root, env.ConfigPath)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, res)
}
