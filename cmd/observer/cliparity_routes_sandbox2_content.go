//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/update/content"
)

// cliparity_routes_sandbox2_content.go: the T18.3 routes (cliparity_routes.go)
// of `observer sandbox content status` and `sandbox content fetch`, for the
// Signed sandbox content card of Terminals > Sandbox settings. Both run the
// verb's own functions (sandboxContentStatusLines, sandboxContentFetchKinds)
// over sandboxContentEnvFor, so the card prints the verb's lines. A fetch
// goes to the one source the node's enrolment allows and keeps the
// last-known-good on a failure, as the verb does; one runs at a time.

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, sandboxContentCLITwinRoutes)
	dashboardWebParity["GET /api/terminal/sandbox/content/status"] = webParity{Verb: "sandbox content status"}
	dashboardWebParity["POST /api/terminal/sandbox/content/fetch"] = webParity{Verb: "sandbox content fetch"}
}

func sandboxContentCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	sec := dashapi.Section("terminals")
	return []dashapi.ExtraRoute{
		env.route("GET /api/terminal/sandbox/content/status", "sandbox content status", sec, env.sandboxContentStatusHandler),
		env.route("POST /api/terminal/sandbox/content/fetch", "sandbox content fetch", sec, env.sandboxContentFetchHandler),
	}
}

// sandboxContentKindView is one sandbox kind and whether its driver is
// active (only an active driver's kind is fetched).
type sandboxContentKindView struct {
	Kind      string `json:"kind"`
	Component string `json:"component"`
	Active    bool   `json:"active"`
}

func sandboxContentKindViews(env sandboxContentEnv) []sandboxContentKindView {
	out := make([]sandboxContentKindView, 0, len(orgclient.SandboxContentKinds))
	for _, r := range orgclient.SandboxContentKinds {
		out = append(out, sandboxContentKindView{Kind: string(r.Kind), Component: r.Component, Active: env.active(r.Kind)})
	}
	return out
}

func (env cliTwinEnv) sandboxContentStatusHandler(w http.ResponseWriter, _ *http.Request) {
	cfg, path, err := sandboxContentLoad(env.ConfigPath)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ce := sandboxContentEnvFor(cfg, path)
	cliTwinOK(w, map[string]any{"lines": sandboxContentStatusLines(ce), "kinds": sandboxContentKindViews(ce)})
}

// sandboxContentFetchBody is `sandbox content fetch [--kind K]`.
type sandboxContentFetchBody struct {
	Kind string `json:"kind"`
}

// sandboxContentFetchRouteMu keeps fetches from the dashboard to one at a
// time.
var sandboxContentFetchRouteMu sync.Mutex

// sandboxContentFetchRouteTimeout bounds one fetch from the dashboard (the
// verb runs until its terminal is closed).
const sandboxContentFetchRouteTimeout = 3 * time.Minute

func (env cliTwinEnv) sandboxContentFetchHandler(w http.ResponseWriter, r *http.Request) {
	var body sandboxContentFetchBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	kind := strings.TrimSpace(body.Kind)
	if kind != "" {
		if _, ok := orgclient.LookupSandboxContentKind(content.Kind(kind)); !ok {
			cliTwinError(w, http.StatusBadRequest, "unknown kind "+kind+" (sandbox.image or sandbox.native_files)")
			return
		}
	}
	cfg, path, err := sandboxContentLoad(env.ConfigPath)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !sandboxContentFetchRouteMu.TryLock() {
		cliTwinError(w, http.StatusConflict, "a fetch is already running; wait for it to finish")
		return
	}
	defer sandboxContentFetchRouteMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), sandboxContentFetchRouteTimeout)
	defer cancel()
	ce := sandboxContentEnvFor(cfg, path)
	var lines []string
	ferr := sandboxContentFetchKinds(ctx, ce, kind, func(l string) { lines = append(lines, l) })
	out := map[string]any{"lines": lines, "kinds": sandboxContentKindViews(ce), "ok": ferr == nil}
	if ferr != nil {
		// The fetch failed for at least one kind; the last-known-good stays,
		// and the lines say so per kind.
		out["error"] = ferr.Error()
	}
	cliTwinOK(w, out)
}
