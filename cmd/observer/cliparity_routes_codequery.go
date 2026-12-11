//go:build !sbo_omit_codeintel

package main

import (
	"context"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/codeintel"
	"github.com/marmutapp/superbased-observer/internal/codeintel/surface"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// cliparity_routes_codequery.go: the T18.3 routes of the `observer codeintel`
// read verbs (search, related, similar, architecture, deadcode, impact,
// query, explain, surfaces), for the Settings code-intelligence explorer.
// Each handler calls what its verb calls (surface.Service, codeIntelRelated,
// codeIntelExplain, surface.Catalog) over codeIntelSurfaceService, so the
// page and the verb cannot drift. All are GET reads.
//
// A path must be absolute (the daemon's working directory means nothing to
// the page) and must name an indexed project, or a file inside one: the
// verb would answer an empty result for anything else, the page says why.

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, codeQueryCLITwinRoutes)
	for route, verb := range codeQueryRouteVerbs {
		dashboardWebParity[route] = webParity{Verb: verb}
	}
}

// codeQueryRouteVerbs ties each route to its verb (the parity table rows).
var codeQueryRouteVerbs = map[string]string{
	"GET /api/codeintel/search":       "codeintel search",
	"GET /api/codeintel/related":      "codeintel related",
	"GET /api/codeintel/similar":      "codeintel similar",
	"GET /api/codeintel/architecture": "codeintel architecture",
	"GET /api/codeintel/deadcode":     "codeintel deadcode",
	"GET /api/codeintel/impact":       "codeintel impact",
	"GET /api/codeintel/query":        "codeintel query",
	"GET /api/codeintel/explain":      "codeintel explain",
	"GET /api/codeintel/surfaces":     "codeintel surfaces",
}

func codeQueryCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	sec := dashapi.Section("settings")
	handlers := map[string]http.HandlerFunc{
		"GET /api/codeintel/search":       env.codeSearchHandler,
		"GET /api/codeintel/related":      env.codeRelationHandler(codeIntelRelatedFn),
		"GET /api/codeintel/similar":      env.codeRelationHandler(codeIntelSimilarFn),
		"GET /api/codeintel/architecture": env.codeArchitectureHandler,
		"GET /api/codeintel/deadcode":     env.codeDeadCodeHandler,
		"GET /api/codeintel/impact":       env.codeImpactHandler,
		"GET /api/codeintel/query":        env.codeQueryHandler,
		"GET /api/codeintel/explain":      env.codeExplainHandler,
		"GET /api/codeintel/surfaces":     codeSurfacesHandler,
	}
	routes := make([]string, 0, len(handlers))
	for p := range handlers {
		routes = append(routes, p)
	}
	slices.Sort(routes)
	out := make([]dashapi.ExtraRoute, 0, len(routes))
	for _, p := range routes {
		out = append(out, env.route(p, codeQueryRouteVerbs[p], sec, handlers[p]))
	}
	return out
}

// codeQueryMaxLimit caps a ?limit (the verbs take any --limit; a page
// asking for more than this is a mistake).
const codeQueryMaxLimit = 500

// codeQuerySvc is one request's surface service, store and the module-off
// note (codeIntelSurfaceService).
type codeQuerySvc struct {
	svc  *surface.Service
	eng  codeintel.Provider
	st   *store.Store
	note string
}

// openCodeQuery builds the service as the verbs' openCodeIntel does.
func (env cliTwinEnv) openCodeQuery(w http.ResponseWriter) (codeQuerySvc, bool) {
	st, ok := env.store(w)
	if !ok {
		return codeQuerySvc{}, false
	}
	cfg, err := env.config()
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, "load config: "+err.Error())
		return codeQuerySvc{}, false
	}
	svc, eng, note := codeIntelSurfaceService(cfg, env.DB)
	return codeQuerySvc{svc: svc, eng: eng, st: st, note: note}, true
}

// codeQueryLimit reads ?limit (def when absent).
func codeQueryLimit(w http.ResponseWriter, r *http.Request, def int) (int, bool) {
	s := strings.TrimSpace(r.URL.Query().Get("limit"))
	if s == "" {
		return def, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > codeQueryMaxLimit {
		cliTwinError(w, http.StatusBadRequest, "limit must be a number from 1 to "+strconv.Itoa(codeQueryMaxLimit))
		return 0, false
	}
	return n, true
}

// absQueryPath reads an absolute path parameter.
func absQueryPath(w http.ResponseWriter, name, p string) (string, bool) {
	p = strings.TrimSpace(p)
	if p == "" || !filepath.IsAbs(p) {
		cliTwinError(w, http.StatusBadRequest, name+" must be an absolute path")
		return "", false
	}
	return filepath.Clean(p), true
}

// indexedProject resolves ?path to an indexed project root: the path itself
// when it is a project key, else its checkout root (as the verb resolves
// it). Anything else is 404.
func indexedProject(ctx context.Context, w http.ResponseWriter, st *store.Store, p string) (string, bool) {
	p, ok := absQueryPath(w, "path", p)
	if !ok {
		return "", false
	}
	projects, err := st.CodeIntelListProjects(ctx)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return "", false
	}
	if slices.Contains(projects, p) {
		return p, true
	}
	if root := resolveProjectRoot(p); slices.Contains(projects, root) {
		return root, true
	}
	cliTwinError(w, http.StatusNotFound, p+" is not an indexed project - run `observer index "+p+"` first")
	return "", false
}

// indexedFile checks that ?file is an absolute path inside an indexed
// project.
func indexedFile(ctx context.Context, w http.ResponseWriter, st *store.Store, p string) (string, bool) {
	p, ok := absQueryPath(w, "file", p)
	if !ok {
		return "", false
	}
	projects, err := st.CodeIntelListProjects(ctx)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return "", false
	}
	for _, proj := range projects {
		base := strings.TrimRight(proj, `/\`)
		if p == base || strings.HasPrefix(p, base+string(filepath.Separator)) {
			return p, true
		}
	}
	cliTwinError(w, http.StatusNotFound, p+" is not inside an indexed project")
	return "", false
}

// reply answers v, with the module-off note when there is one.
func (q codeQuerySvc) reply(w http.ResponseWriter, v map[string]any) {
	if q.note != "" {
		v["note"] = q.note
	}
	cliTwinOK(w, v)
}

// symbolsOrEmpty keeps an empty answer a JSON [] (not null).
func symbolsOrEmpty(s []codeintel.SymbolMatch) []codeintel.SymbolMatch {
	if s == nil {
		return []codeintel.SymbolMatch{}
	}
	return s
}

// codeSearchHandler is `codeintel search <q> [path] [--all-projects]`:
// ?q, ?path (absent with ?all=1), ?limit (20).
func (env cliTwinEnv) codeSearchHandler(w http.ResponseWriter, r *http.Request) {
	qs := r.URL.Query()
	q := strings.TrimSpace(qs.Get("q"))
	if q == "" {
		cliTwinError(w, http.StatusBadRequest, "q is required")
		return
	}
	limit, ok := codeQueryLimit(w, r, 20)
	if !ok {
		return
	}
	cq, ok := env.openCodeQuery(w)
	if !ok {
		return
	}
	project := ""
	if all, _ := strconv.ParseBool(qs.Get("all")); !all {
		if project, ok = indexedProject(r.Context(), w, cq.st, qs.Get("path")); !ok {
			return
		}
	}
	syms, err := cq.svc.Search(r.Context(), project, q, limit)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cq.reply(w, map[string]any{"project": project, "query": q, "results": symbolsOrEmpty(syms)})
}

// codeRelationHandler is `codeintel related|similar <file> <symbol>`:
// ?file, ?symbol, ?limit (10).
func (env cliTwinEnv) codeRelationHandler(rel relationFn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		qs := r.URL.Query()
		symbol := strings.TrimSpace(qs.Get("symbol"))
		if symbol == "" {
			cliTwinError(w, http.StatusBadRequest, "symbol is required")
			return
		}
		limit, ok := codeQueryLimit(w, r, 10)
		if !ok {
			return
		}
		cq, ok := env.openCodeQuery(w)
		if !ok {
			return
		}
		file, ok := indexedFile(r.Context(), w, cq.st, qs.Get("file"))
		if !ok {
			return
		}
		out, found, err := codeIntelRelated(r.Context(), cq.svc, cq.eng, file, symbol, limit, rel)
		if err != nil {
			cliTwinError(w, http.StatusInternalServerError, err.Error())
			return
		}
		cq.reply(w, map[string]any{"file": file, "symbol": symbol, "found": found, "results": symbolsOrEmpty(out)})
	}
}

// codeArchitectureHandler is `codeintel architecture [path]`: ?path.
func (env cliTwinEnv) codeArchitectureHandler(w http.ResponseWriter, r *http.Request) {
	cq, ok := env.openCodeQuery(w)
	if !ok {
		return
	}
	project, ok := indexedProject(r.Context(), w, cq.st, r.URL.Query().Get("path"))
	if !ok {
		return
	}
	arch, err := cq.svc.Architecture(r.Context(), project)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cq.reply(w, map[string]any{"project": project, "architecture": arch})
}

// codeDeadCodeHandler is `codeintel deadcode [path] [--include-exported]`:
// ?path, ?include_exported=1.
func (env cliTwinEnv) codeDeadCodeHandler(w http.ResponseWriter, r *http.Request) {
	cq, ok := env.openCodeQuery(w)
	if !ok {
		return
	}
	qs := r.URL.Query()
	project, ok := indexedProject(r.Context(), w, cq.st, qs.Get("path"))
	if !ok {
		return
	}
	includeExp, _ := strconv.ParseBool(qs.Get("include_exported"))
	dead, err := cq.svc.DeadCode(r.Context(), project, !includeExp)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	results := any(dead)
	if dead == nil {
		results = []any{}
	}
	cq.reply(w, map[string]any{"project": project, "results": results})
}

// codeImpactHandler is `codeintel impact <symbol...> --path P`: ?path and
// one or more ?symbol (a comma list works too).
func (env cliTwinEnv) codeImpactHandler(w http.ResponseWriter, r *http.Request) {
	qs := r.URL.Query()
	var symbols []string
	for _, v := range qs["symbol"] {
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				symbols = append(symbols, s)
			}
		}
	}
	if len(symbols) == 0 {
		cliTwinError(w, http.StatusBadRequest, "at least one symbol is required")
		return
	}
	cq, ok := env.openCodeQuery(w)
	if !ok {
		return
	}
	project, ok := indexedProject(r.Context(), w, cq.st, qs.Get("path"))
	if !ok {
		return
	}
	out, err := cq.svc.Impact(r.Context(), project, symbols)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cq.reply(w, map[string]any{"project": project, "symbols": symbols, "results": symbolsOrEmpty(out)})
}

// codeQueryHandler is `codeintel query <cypher> --path P`: ?path, ?cypher.
// A query the engine cannot run is the caller's mistake: 400.
func (env cliTwinEnv) codeQueryHandler(w http.ResponseWriter, r *http.Request) {
	qs := r.URL.Query()
	cypher := strings.TrimSpace(qs.Get("cypher"))
	if cypher == "" {
		cliTwinError(w, http.StatusBadRequest, "cypher is required")
		return
	}
	cq, ok := env.openCodeQuery(w)
	if !ok {
		return
	}
	project, ok := indexedProject(r.Context(), w, cq.st, qs.Get("path"))
	if !ok {
		return
	}
	rs, err := cq.svc.Query(r.Context(), project, cypher)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	cols, rows := rs.Columns, rs.Rows
	if cols == nil {
		cols = []string{}
	}
	if rows == nil {
		rows = [][]string{}
	}
	cq.reply(w, map[string]any{"project": project, "columns": cols, "rows": rows})
}

// codeExplainHandler is `codeintel explain <file>`: ?file.
func (env cliTwinEnv) codeExplainHandler(w http.ResponseWriter, r *http.Request) {
	st, ok := env.store(w)
	if !ok {
		return
	}
	file, ok := indexedFile(r.Context(), w, st, r.URL.Query().Get("file"))
	if !ok {
		return
	}
	rep, err := codeIntelExplain(r.Context(), st, file)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, rep)
}

// codeSurfacesHandler is `codeintel surfaces`.
func codeSurfacesHandler(w http.ResponseWriter, _ *http.Request) {
	out := []map[string]string{}
	for _, s := range surface.Catalog() {
		out = append(out, map[string]string{"name": s.Name, "description": s.Description})
	}
	cliTwinOK(w, map[string]any{"surfaces": out})
}
