//go:build !sbo_omit_telemetry

package main

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// telemetry_view_dashboard.go is the web twin of `observer telemetry
// view-token` on the usage telemetry card (Settings, Account): list, make
// ("Open my telemetry") and revoke. Each handler calls the function the CLI
// verb calls (telemetryViewList, telemetryViewCreate, telemetryViewRevoke).
// The writes go through person (telemetryDashboardRoutes): a JSON body, and
// a request an AI agent's process sent is refused, since a view token is a
// key to the person's telemetry. The token comes back only in the answer to
// the click that made it, for the page to open; it is never logged.

func telemetryViewRoutes(person func(http.HandlerFunc) http.HandlerFunc, route func(string, http.HandlerFunc) dashapi.ExtraRoute) []dashapi.ExtraRoute {
	return []dashapi.ExtraRoute{
		route("GET /api/telemetry/view-token", telemetryViewListHandler),
		route("POST /api/telemetry/view-token/create", person(telemetryViewCreateHandler)),
		route("POST /api/telemetry/view-token/revoke", person(telemetryViewRevokeHandler)),
	}
}

// telemetryViewAnswer writes a view-token result: a "cannot be used here"
// is a 200 with supported=false and the reason; a failure is a 502.
func telemetryViewAnswer(w http.ResponseWriter, v any, st telemetryViewState, err error) {
	switch {
	case errors.Is(err, errTelemetryViewUnavailable):
		st.Supported = false
		telemetryJSON(w, http.StatusOK, st)
	case err != nil:
		telemetryJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "view": st})
	default:
		telemetryJSON(w, http.StatusOK, v)
	}
}

func telemetryViewListHandler(w http.ResponseWriter, r *http.Request) {
	cfg, err := loadTelemetryConfig()
	if err != nil {
		telemetryJSONError(w, http.StatusInternalServerError, err.Error(), "")
		return
	}
	st, err := telemetryViewList(r.Context(), cfg)
	telemetryViewAnswer(w, st, st, err)
}

// telemetryViewCreateHandler is `view-token create`: {"scope": "install" |
// "group", "ttl_hours": n}. The default is this machine for one day.
func telemetryViewCreateHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Scope    string `json:"scope"`
		TTLHours int    `json:"ttl_hours"`
	}
	if !decodeTelemetryBody(w, r, &req) {
		return
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "install"
	}
	if scope != "install" && scope != "group" {
		telemetryJSONError(w, http.StatusBadRequest, "scope is install (this machine) or group (your linked machines)", "bad_scope")
		return
	}
	ttl := telemetryViewOpenTTL
	if req.TTLHours != 0 {
		ttl = time.Duration(req.TTLHours) * time.Hour
	}
	if ttl < time.Hour || ttl > telemetryViewMaxTTL {
		telemetryJSONError(w, http.StatusBadRequest, "a view token lasts between 1 hour and 30 days", "bad_ttl")
		return
	}
	cfg, err := loadTelemetryConfig()
	if err != nil {
		telemetryJSONError(w, http.StatusInternalServerError, err.Error(), "")
		return
	}
	m, err := telemetryViewCreate(r.Context(), cfg, scope, ttl)
	telemetryViewAnswer(w, m, m.telemetryViewState, err)
}

// telemetryViewRevokeHandler is `view-token revoke <id>` ({"id": "..."}) or
// `--all` ({"all": true}).
func telemetryViewRevokeHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID  string `json:"id"`
		All bool   `json:"all"`
	}
	if !decodeTelemetryBody(w, r, &req) {
		return
	}
	id := strings.TrimSpace(req.ID)
	if (id == "") == !req.All {
		telemetryJSONError(w, http.StatusBadRequest, "name one token id, or all", "bad_request")
		return
	}
	cfg, err := loadTelemetryConfig()
	if err != nil {
		telemetryJSONError(w, http.StatusInternalServerError, err.Error(), "")
		return
	}
	st, n, err := telemetryViewRevoke(r.Context(), cfg, id)
	telemetryViewAnswer(w, map[string]any{"revoked": n, "state": st}, st, err)
}
