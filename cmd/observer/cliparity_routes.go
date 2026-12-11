package main

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// cliparity_routes.go is the seam of T18.3 (Observer web parity, Rahul
// 2026-12-07: "anything that we do on console, we should also be able to do
// via the web UI"): dashboard routes for CLI verbs that had none. Every
// handler calls the SAME function its verb calls (sessionHoldPlace,
// audit.List, buildProcessStats, codeIntelIndexStatus, archiveRehydrate,
// controlCall, ...), never a second implementation, so the page and the
// verb cannot drift. Each feature's build-tagged file appends its route func
// from init, so a build without the feature mounts none.
//
// Every route is owner-local (Local): the verbs read and change this
// machine's own data. A route of a verb an optional component owns answers
// 404 component_not_installed while that component is inactive, from the
// same predicate the CLI verb gate uses (verbComponents,
// componentSnapshotFor), so the page and the verb agree. A write needs a JSON
// body and the dashboard's double-submit confirm token, like the other
// owner-local writes. Most of these verbs are not guarded for an agent (no
// R-165, R-167 or R-168 row), so neither is their route; a route whose verb
// is a person's call (an org secret, a trust decision) refuses an agent's
// request with personOnly, and carries its verb's guard row.

// cliTwinEnv is what a route func is built with.
type cliTwinEnv struct {
	// ConfigPath is the daemon's --config ("" = the default); a handler
	// loads the config per request, as the verb loads it per run.
	ConfigPath string
	// DB is the daemon's database (nil when building patterns only).
	DB *sql.DB
	// Caller names who opened a request's connection (the terminal host's
	// launch caller; nil: no terminal host, so no agent can be told apart).
	// A route whose verb is a person's call refuses an agent with it
	// (personOnly).
	Caller func(ctx context.Context, client, server netip.AddrPort) (initiator, parentSession string)
}

// personOnly refuses a request an AI agent's process sent (403
// agent_initiated), as the telemetry and SandHold cards do; what names the
// change for the refusal.
func (env cliTwinEnv) personOnly(what string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if env.Caller != nil {
			client, server := telemetryRequestEnds(r)
			if who, _ := env.Caller(r.Context(), client, server); who == dashapi.InitiatorAgent {
				cliTwinJSON(w, http.StatusForbidden, map[string]string{
					"error": "An AI agent asked to " + what + ". Only a person does that.",
					"code":  "agent_initiated",
				})
				return
			}
		}
		h(w, r)
	}
}

// cliTwinRouteFuncs are the registered route funcs.
var cliTwinRouteFuncs []func(cliTwinEnv) []dashapi.ExtraRoute

// cliTwinDashboardRoutes returns every registered route.
func cliTwinDashboardRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	var out []dashapi.ExtraRoute
	for _, f := range cliTwinRouteFuncs {
		out = append(out, f(env)...)
	}
	return out
}

// route builds one Local route of verb (its top-level word picks the
// owning component, as gateComponentVerbs does).
func (env cliTwinEnv) route(pattern, verb string, section dashapi.Section, h http.HandlerFunc) dashapi.ExtraRoute {
	top, _, _ := strings.Cut(verb, " ")
	return dashapi.ExtraRoute{
		Pattern:    pattern,
		Capability: dashapi.CapabilityLocal,
		Section:    section,
		Handler:    env.componentGate(top, h),
	}
}

// componentGate refuses while the component that owns the top-level verb is
// inactive (the CLI verb gate's refusal, as a 404).
func (env cliTwinEnv) componentGate(top string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if id, ok := verbComponents()[top]; ok {
			if snap := componentSnapshotFor(env.ConfigPath); !snap.Active(id) {
				cliTwinJSON(w, http.StatusNotFound, map[string]string{
					"error":  snap.RefusalLine(id),
					"code":   "component_not_installed",
					"detail": id,
				})
				return
			}
		}
		h(w, r)
	}
}

// config loads the config the way loadConfigAndDB does.
func (env cliTwinEnv) config() (config.Config, error) {
	return config.Load(config.LoadOptions{GlobalPath: env.ConfigPath})
}

// store returns the daemon's store, or answers 503 when there is no database.
func (env cliTwinEnv) store(w http.ResponseWriter) (*store.Store, bool) {
	if env.DB == nil {
		cliTwinError(w, http.StatusServiceUnavailable, "no database")
		return nil, false
	}
	return store.New(env.DB), true
}

// cliTwinConfirmCookie / cliTwinConfirmHeader are the dashboard's
// double-submit names (manage_core.go).
const (
	cliTwinConfirmCookie = "sb_remote_confirm"
	cliTwinConfirmHeader = "X-Observer-Confirm" //nolint:gosec // G101: a header name
)

// cliTwinWrite checks a write: a JSON body and the confirm token, then
// decodes the body into v (an empty body leaves v as it is).
func cliTwinWrite(w http.ResponseWriter, r *http.Request, v any) bool {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "application/json") {
		cliTwinError(w, http.StatusUnsupportedMediaType, "application/json required")
		return false
	}
	h := strings.TrimSpace(r.Header.Get(cliTwinConfirmHeader))
	ck, err := r.Cookie(cliTwinConfirmCookie)
	if h == "" || err != nil || subtle.ConstantTimeCompare([]byte(h), []byte(strings.TrimSpace(ck.Value))) != 1 {
		cliTwinError(w, http.StatusForbidden, "forbidden: missing or mismatched confirm token - reload the panel")
		return false
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		cliTwinError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

func cliTwinJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func cliTwinError(w http.ResponseWriter, status int, msg string) {
	cliTwinJSON(w, status, map[string]string{"error": msg})
}

// cliTwinOK answers 200 with v.
func cliTwinOK(w http.ResponseWriter, v any) { cliTwinJSON(w, http.StatusOK, v) }
