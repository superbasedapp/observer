//go:build !sbo_omit_telemetry

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// telemetry_dashboard_ops.go is the web twin of the `observer telemetry`
// verbs the usage telemetry card had no control for (T18.3, Rahul
// 2026-12-07: "anything that we do on console, we should also be able to do
// via the web UI"): enable / disable (the sending loop, the second key after
// consent), data / delete (what the telemetry server holds for this
// machine), reset-id, register (a self-hosted reporter's enrollment code)
// and nudge-scan. Each handler calls the function the CLI verb calls
// (setTelemetryEnabled, telemetryOwnData, telemetryOwnDelete,
// telemetryResetID, telemetryRegisterWithCode, runTelemetryNudgeScan), so
// the button and the terminal share one code path and one set of
// credentials.
//
// The routes are local-only like the rest of the card. Every write goes
// through person (telemetryDashboardRoutes): it needs a JSON body and
// refuses a request an AI agent's process sent. The enrollment code is
// input only: it is never logged or returned.

// telemetryRegisterCodeMax bounds the pasted enrollment code.
const telemetryRegisterCodeMax = 512

// telemetryOpsRoutes returns the routes; person and route are
// telemetryDashboardRoutes' wrappers.
func telemetryOpsRoutes(person func(http.HandlerFunc) http.HandlerFunc, route func(string, http.HandlerFunc) dashapi.ExtraRoute) []dashapi.ExtraRoute {
	return []dashapi.ExtraRoute{
		route("POST /api/telemetry/enable", person(telemetryEnabledHandler(true))),
		route("POST /api/telemetry/disable", person(telemetryEnabledHandler(false))),
		route("GET /api/telemetry/data", telemetryDataHandler),
		route("POST /api/telemetry/delete", person(telemetryDeleteHandler)),
		route("POST /api/telemetry/reset-id", person(telemetryResetIDHandler)),
		route("POST /api/telemetry/register", person(telemetryRegisterHandler)),
		route("POST /api/telemetry/nudge-scan", person(telemetryNudgeScanHandler)),
	}
}

// decodeTelemetryBody reads a small JSON body into v; an empty body leaves
// v as it is.
func decodeTelemetryBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(v); err != nil && !errors.Is(err, io.EOF) {
		telemetryJSONError(w, http.StatusBadRequest, "invalid JSON body", "")
		return false
	}
	return true
}

// telemetryEnabledHandler is `observer telemetry enable | disable`: it sets
// [telemetry] enabled and pokes this daemon's supervisor so the change
// applies without a restart.
func telemetryEnabledHandler(enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if err := setTelemetryEnabled(enabled); err != nil {
			telemetryJSONError(w, http.StatusInternalServerError, err.Error(), "")
			return
		}
		telemetryRuntimeChanged()
		cfg, err := loadTelemetryConfig()
		if err != nil {
			telemetryJSONError(w, http.StatusInternalServerError, err.Error(), "")
			return
		}
		telemetryJSON(w, http.StatusOK, map[string]any{"settings": telemetrySettingsFor(cfg)})
	}
}

// telemetryServerDoc is the telemetry server's own document, kept as JSON
// when it is JSON (the CLI prints it indented, or as text when it is not).
func telemetryServerDoc(raw json.RawMessage) any {
	if json.Valid(raw) {
		return raw
	}
	return string(raw)
}

// errNoCloudTelemetryLane: this build has no cloud telemetry lane. It is
// declared here, in every build, so the routes can answer it as "not in this
// build" (501) and not as a server failure (GATE-FIX-C); only a build
// without the lane (telemetry_cloudlane_omit.go) returns it.
var errNoCloudTelemetryLane = errors.New("this build has no cloud telemetry lane (cloud.intelligence omitted); register with a self-hosted reporter: observer telemetry register")

// telemetryFailure is the status and code for a telemetry action that
// failed: a lane this build does not have is 501 not_in_build; anything
// else came from the telemetry server, or could not reach it, and is 502.
func telemetryFailure(err error) (int, string) {
	if errors.Is(err, errNoCloudTelemetryLane) {
		return http.StatusNotImplemented, "not_in_build"
	}
	return http.StatusBadGateway, ""
}

// telemetryOwnError answers a failed own-data action: the two local
// refusals (TEL-2: nothing held, the kill switch) are 409 with their code,
// the rest as telemetryFailure says.
func telemetryOwnError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errTelemetryNothingHeld):
		telemetryJSONError(w, http.StatusConflict, err.Error(), "nothing_held")
	case errors.Is(err, errTelemetryKillSwitch):
		telemetryJSONError(w, http.StatusConflict, err.Error(), "kill_switch")
	default:
		status, code := telemetryFailure(err)
		telemetryJSONError(w, status, err.Error(), code)
	}
}

// telemetryDataHandler is `observer telemetry data [--full]` (?full=1).
func telemetryDataHandler(w http.ResponseWriter, r *http.Request) {
	full := r.URL.Query().Get("full")
	raw, err := telemetryOwnData(r.Context(), full == "1" || full == "true")
	if err != nil {
		telemetryOwnError(w, err)
		return
	}
	telemetryJSON(w, http.StatusOK, map[string]any{"data": telemetryServerDoc(raw)})
}

// telemetryDeleteHandler is `observer telemetry delete --yes`; the body's
// confirm is the --yes.
func telemetryDeleteHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if !decodeTelemetryBody(w, r, &req) {
		return
	}
	if !req.Confirm {
		telemetryJSONError(w, http.StatusBadRequest, "This removes this machine's server-side telemetry. Confirm to delete it.", "confirm_required")
		return
	}
	raw, stillOn, err := telemetryOwnDelete(r.Context())
	if err != nil {
		telemetryOwnError(w, err)
		return
	}
	telemetryJSON(w, http.StatusOK, map[string]any{"data": telemetryServerDoc(raw), "still_on": stillOn})
}

// telemetryResetIDHandler is `observer telemetry reset-id [--yes]`. The page
// always confirms first, so confirm is required here on either lane; it is
// the --yes the cloud lane needs.
func telemetryResetIDHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if !decodeTelemetryBody(w, r, &req) {
		return
	}
	if !req.Confirm {
		telemetryJSONError(w, http.StatusBadRequest, errTelemetryResetNeedsYes.Error(), "confirm_required")
		return
	}
	msg, err := telemetryResetID(r.Context(), req.Confirm)
	if err != nil {
		status, code := telemetryFailure(err)
		telemetryJSONError(w, status, err.Error(), code)
		return
	}
	telemetryRuntimeChanged()
	telemetryJSON(w, http.StatusOK, map[string]any{"message": msg})
}

// telemetryRegisterHandler is `observer telemetry register --code`.
func telemetryRegisterHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !decodeTelemetryBody(w, r, &req) {
		return
	}
	code := strings.TrimSpace(req.Code)
	if code == "" || len(code) > telemetryRegisterCodeMax {
		telemetryJSONError(w, http.StatusBadRequest, "Paste the enrollment code from the reporter's operator (reporterd admin enroll).", "code_required")
		return
	}
	msg, err := telemetryRegisterWithCode(code)
	if err != nil {
		telemetryJSONError(w, http.StatusBadGateway, err.Error(), "")
		return
	}
	telemetryRuntimeChanged()
	telemetryJSON(w, http.StatusOK, map[string]any{"message": msg})
}

// telemetryNudgeScanHandler is `observer telemetry nudge-scan [--days N]
// [--min-count N] [--min-len N] [--apply]`, with the CLI's defaults for an
// omitted field. It answers the CLI's own counts-only report.
func telemetryNudgeScanHandler(w http.ResponseWriter, r *http.Request) {
	req := struct {
		Days     int  `json:"days"`
		MinCount int  `json:"min_count"`
		MinLen   int  `json:"min_len"`
		Apply    bool `json:"apply"`
	}{Days: 30, MinCount: 3, MinLen: 40}
	if !decodeTelemetryBody(w, r, &req) {
		return
	}
	if req.Days < 1 || req.Days > 3650 || req.MinCount < 1 || req.MinCount > 1_000_000 || req.MinLen < 0 || req.MinLen > 1_000_000 {
		telemetryJSONError(w, http.StatusBadRequest, "days must be 1 to 3650, min_count at least 1 and min_len 0 or more", "bad_args")
		return
	}
	var out bytes.Buffer
	if err := runTelemetryNudgeScan(&out, req.Days, req.MinCount, req.MinLen, req.Apply); err != nil {
		telemetryJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "output": out.String()})
		return
	}
	telemetryJSON(w, http.StatusOK, map[string]any{"output": out.String(), "applied": req.Apply})
}
