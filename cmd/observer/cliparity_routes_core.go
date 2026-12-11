package main

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/mcp/audit"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// cliparity_routes_core.go: the T18.3 routes of core verbs (cliparity_routes.go):
// session retention holds, the MCP retrieval log (mcp-audit), the handoff
// list and the built-in eval scorer names.

func init() { cliTwinRouteFuncs = append(cliTwinRouteFuncs, coreCLITwinRoutes) }

func coreCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	sessions := dashapi.Section("sessions")
	settings := dashapi.Section("settings")
	return []dashapi.ExtraRoute{
		env.route("GET /api/sessions/holds", "sessions holds", sessions, env.sessionHoldsHandler),
		env.route("POST /api/sessions/holds/hold", "sessions hold", sessions, env.sessionHoldHandler),
		env.route("POST /api/sessions/holds/release", "sessions release", sessions, env.sessionReleaseHandler),
		env.route("GET /api/mcp-audit/list", "mcp-audit list", settings, env.mcpAuditListHandler(false)),
		env.route("GET /api/mcp-audit/denied", "mcp-audit denied", settings, env.mcpAuditListHandler(true)),
		env.route("GET /api/mcp-audit/stats", "mcp-audit stats", settings, env.mcpAuditStatsHandler),
		env.route("GET /api/mcp-audit/top-paths", "mcp-audit top-paths", settings, env.mcpAuditTopPathsHandler),
		env.route("POST /api/mcp-audit/purge", "mcp-audit purge", settings, env.mcpAuditPurgeHandler),
		env.route("GET /api/handoffs", "handoff list", sessions, env.handoffListHandler),
		env.route("GET /api/eval/scorers", "eval scorers", dashapi.Section("app-evals"), evalScorersHandler),
	}
}

// ---- sessions hold / release / holds ----------------------------------------

// sessionHoldBody is the hold and release body.
type sessionHoldBody struct {
	SessionID string `json:"session_id"`
	Note      string `json:"note,omitempty"`
}

// sessionHoldStatus maps a hold error onto a status: an unknown or ambiguous
// id prefix and a too-long note are the caller's.
func sessionHoldStatus(err error) int {
	var amb *store.ErrSessionPrefixAmbiguous
	switch {
	case errors.Is(err, store.ErrSessionNotFound):
		return http.StatusNotFound
	case errors.As(err, &amb), errors.Is(err, store.ErrSessionHoldNoteTooLong),
		strings.HasPrefix(err.Error(), "session id prefix"):
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func (env cliTwinEnv) sessionHoldsHandler(w http.ResponseWriter, r *http.Request) {
	st, ok := env.store(w)
	if !ok {
		return
	}
	holds, err := sessionHoldList(r.Context(), st)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{"holds": holds, "scope": "node", "note": sessionHoldScope})
}

func (env cliTwinEnv) sessionHoldHandler(w http.ResponseWriter, r *http.Request) {
	var body sessionHoldBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.SessionID) == "" {
		cliTwinError(w, http.StatusBadRequest, "session_id is required")
		return
	}
	st, ok := env.store(w)
	if !ok {
		return
	}
	id, created, err := sessionHoldPlace(r.Context(), st, body.SessionID, body.Note, time.Now().UTC())
	if err != nil {
		cliTwinError(w, sessionHoldStatus(err), err.Error())
		return
	}
	cliTwinOK(w, map[string]any{"session_id": id, "held": true, "created": created, "scope": "node", "note": sessionHoldScope})
}

func (env cliTwinEnv) sessionReleaseHandler(w http.ResponseWriter, r *http.Request) {
	var body sessionHoldBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.SessionID) == "" {
		cliTwinError(w, http.StatusBadRequest, "session_id is required")
		return
	}
	st, ok := env.store(w)
	if !ok {
		return
	}
	id, released, err := sessionHoldRelease(r.Context(), st, body.SessionID)
	if err != nil {
		cliTwinError(w, sessionHoldStatus(err), err.Error())
		return
	}
	if !released {
		cliTwinError(w, http.StatusNotFound, id+" is not held")
		return
	}
	cliTwinOK(w, map[string]any{"session_id": id, "released": true})
}

// ---- mcp-audit ----------------------------------------------------------------

// mcpAuditSince reads ?since= the way the verbs read --since (default 24h;
// empty or 0 = all time).
func mcpAuditSince(r *http.Request) (time.Duration, error) {
	raw := "24h"
	if q := r.URL.Query(); q.Has("since") {
		raw = q.Get("since")
	}
	return parseSinceFlag(raw)
}

// mcpAuditLimit reads ?limit= (the verb's default when absent).
func mcpAuditLimit(r *http.Request, def int) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, errors.New("limit must be a whole number")
	}
	return n, nil
}

// mcpAuditListHandler is `mcp-audit list` (filters session, tool, since,
// limit) or, denied, `mcp-audit denied` (since, limit): both audit.List.
func (env cliTwinEnv) mcpAuditListHandler(denied bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if env.DB == nil {
			cliTwinError(w, http.StatusServiceUnavailable, "no database")
			return
		}
		since, err := mcpAuditSince(r)
		if err != nil {
			cliTwinError(w, http.StatusBadRequest, err.Error())
			return
		}
		limit, err := mcpAuditLimit(r, 50)
		if err != nil {
			cliTwinError(w, http.StatusBadRequest, err.Error())
			return
		}
		opts := audit.ListOptions{Since: since, Limit: limit, OnlyDenied: denied}
		if !denied {
			opts.SessionID = strings.TrimSpace(r.URL.Query().Get("session"))
			opts.Tool = strings.TrimSpace(r.URL.Query().Get("tool"))
		}
		rows, err := audit.List(r.Context(), env.DB, opts)
		if err != nil {
			cliTwinError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if rows == nil {
			rows = []audit.ListRow{}
		}
		cliTwinOK(w, rows)
	}
}

func (env cliTwinEnv) mcpAuditStatsHandler(w http.ResponseWriter, r *http.Request) {
	if env.DB == nil {
		cliTwinError(w, http.StatusServiceUnavailable, "no database")
		return
	}
	since, err := mcpAuditSince(r)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	stats, err := audit.StatsSummary(r.Context(), env.DB, since)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, stats)
}

func (env cliTwinEnv) mcpAuditTopPathsHandler(w http.ResponseWriter, r *http.Request) {
	if env.DB == nil {
		cliTwinError(w, http.StatusServiceUnavailable, "no database")
		return
	}
	since, err := mcpAuditSince(r)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	limit, err := mcpAuditLimit(r, 20)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	paths, err := audit.TopPaths(r.Context(), env.DB, since, limit)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if paths == nil {
		paths = []audit.TopPath{}
	}
	cliTwinOK(w, paths)
}

// mcpAuditPurgeBody is `mcp-audit purge --older-than X --yes`.
type mcpAuditPurgeBody struct {
	OlderThan string `json:"older_than"`
	Confirm   bool   `json:"confirm"`
}

func (env cliTwinEnv) mcpAuditPurgeHandler(w http.ResponseWriter, r *http.Request) {
	var body mcpAuditPurgeBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	olderThan, err := mcpAuditPurgeWindow(body.OlderThan, body.Confirm)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	if env.DB == nil {
		cliTwinError(w, http.StatusServiceUnavailable, "no database")
		return
	}
	n, err := audit.Purge(r.Context(), env.DB, olderThan)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{"deleted": n, "older_than": olderThan.String()})
}

// ---- handoff list ---------------------------------------------------------------

// handoffView is one recorded handoff (store.HandoffRecord's list columns).
type handoffView struct {
	ID               int64     `json:"id"`
	CreatedAt        time.Time `json:"created_at"`
	SourceSessionID  string    `json:"source_session_id"`
	SourceTool       string    `json:"source_tool"`
	TargetTool       string    `json:"target_tool"`
	CarryMode        string    `json:"carry_mode"`
	ForkKind         string    `json:"fork_kind"`
	ForkMessageIndex int       `json:"fork_message_index,omitempty"`
	TargetSessionID  string    `json:"target_session_id,omitempty"`
	Delivery         string    `json:"delivery"`
	DeliveryRef      string    `json:"delivery_ref"`
	ProjectRoot      string    `json:"project_root,omitempty"`
}

func (env cliTwinEnv) handoffListHandler(w http.ResponseWriter, r *http.Request) {
	if env.DB == nil {
		cliTwinError(w, http.StatusServiceUnavailable, "no database")
		return
	}
	limit, err := mcpAuditLimit(r, 20)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg, err := env.config()
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, "load config: "+err.Error())
		return
	}
	linked, rows, err := handoffList(r.Context(), cfg, env.DB, limit)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]handoffView, 0, len(rows))
	for _, h := range rows {
		out = append(out, handoffView{
			ID: h.ID, CreatedAt: h.CreatedAt, SourceSessionID: h.SourceSessionID, SourceTool: h.SourceTool,
			TargetTool: h.TargetTool, CarryMode: h.CarryMode, ForkKind: h.ForkKind, ForkMessageIndex: h.ForkMessageIndex,
			TargetSessionID: h.TargetSessionID, Delivery: h.Delivery, DeliveryRef: h.DeliveryRef, ProjectRoot: h.ProjectRoot,
		})
	}
	cliTwinOK(w, map[string]any{"handoffs": out, "linked": linked})
}

// ---- eval scorers ---------------------------------------------------------------

// evalScorersHandler is `eval scorers` (and its `obs eval scorers` alias):
// obsEvalScorerNames, empty in a build without observability.
func evalScorersHandler(w http.ResponseWriter, _ *http.Request) {
	names := obsEvalScorerNames()
	if names == nil {
		names = []string{}
	}
	cliTwinOK(w, map[string]any{"scorers": names})
}
