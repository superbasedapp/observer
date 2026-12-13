package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/telemetryweb"
)

// telemetry_view.go: a person sees their own telemetry (fork step F006;
// ported from observer_reporter T27, 2026-12-09).
//
// An install mints a view token over the device lane; the person's browser
// signs in with it at /me/telemetry/ and reads /v1/me/telemetry/*. A token
// is read-only, expires, can be revoked by the install that made it or by
// its own bearer, and sees only the install that made it, or, made with
// scope "group", the members of that install's link group who had joined by
// the time it was made, while that install is still one of them. The scope
// is enforced in SQL (store/telemetry_user.go), not here. A bearer sees and
// revokes only its own token; listing and revoking the others is the
// install's, over the device lane.
//
//	GET    /v1/telemetry/view-tokens        this install's view tokens   (token + proof)
//	POST   /v1/telemetry/view-tokens        mint one {scope, ttl_seconds} (token + proof)
//	DELETE /v1/telemetry/view-tokens        revoke them all              (token + proof)
//	DELETE /v1/telemetry/view-tokens/{id}   revoke one                   (token + proof)
//
//	GET    /v1/me/telemetry/scope           the token, its machines      (view token)
//	GET    /v1/me/telemetry/overview        machines, per day, event mix (view token)
//	GET    /v1/me/telemetry/models          models, tokens, tools, adapters
//	GET    /v1/me/telemetry/errors          errors by class, per day
//	GET    /v1/me/telemetry/events          raw events, paged, by event name
//	GET    /v1/me/telemetry/compare         two periods side by side
//	GET    /v1/me/telemetry/export          CSV or JSON of the events
//	GET    /v1/me/telemetry/tokens          the token in use (only it)
//	DELETE /v1/me/telemetry/tokens/{id}     revoke the token in use by its id
//	                                        (another id: 403)
//	DELETE /v1/me/telemetry/token           revoke the token in use (Sign out)
//	GET    /me/telemetry/                   the page and its guide (static, strict CSP)
//
// The token travels only in the Authorization header. Every route mounts
// only while the lane is on (telemetry.go).

// telemetryViewFeature is the /v1/telemetry/config capability for view
// tokens (cloudclient.TelemetryViewFeature).
const telemetryViewFeature = "view"

// --- install side (device token + proof) ---

func (s *Server) handleViewTokenList(w http.ResponseWriter, r *http.Request) {
	p, ok := telemetryPrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no telemetry principal")
		return
	}
	ts, err := s.store.ListViewTokens(r.Context(), p.InstallID, s.now())
	if err != nil {
		s.log.Error("cloudserver/api: view tokens list", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"install_id": p.InstallID, "tokens": ts, "view_path": telemetryweb.MePath})
}

func (s *Server) handleViewTokenMint(w http.ResponseWriter, r *http.Request) {
	p, ok := telemetryPrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no telemetry principal")
		return
	}
	var req struct {
		Scope      string `json:"scope"`
		TTLSeconds int64  `json:"ttl_seconds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	tok, info, err := s.store.MintViewToken(r.Context(), p.InstallID, req.Scope, time.Duration(req.TTLSeconds)*time.Second, s.now())
	switch {
	case errors.Is(err, store.ErrViewTokenRequest):
		writeErr(w, http.StatusBadRequest, "bad_request", strings.TrimPrefix(err.Error(), store.ErrViewTokenRequest.Error()+": "))
		return
	case errors.Is(err, store.ErrViewTokenLimit):
		writeErr(w, http.StatusConflict, "too_many_view_tokens", "this machine already has 10 live view tokens; revoke one first")
		return
	case err != nil:
		s.log.Error("cloudserver/api: view token mint", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not make a view token")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "info": info, "view_path": telemetryweb.MePath})
}

func (s *Server) handleViewTokenRevoke(w http.ResponseWriter, r *http.Request) {
	p, ok := telemetryPrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no telemetry principal")
		return
	}
	n, err := s.store.RevokeViewTokens(r.Context(), p.InstallID, r.PathValue("id"), s.now())
	switch {
	case errors.Is(err, store.ErrViewTokenNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "no view token with that id on this machine")
		return
	case err != nil:
		s.log.Error("cloudserver/api: view token revoke", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "revoke failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": n})
}

// --- browser side (view token) ---

type viewScopeKey struct{}

func viewScopeFrom(ctx context.Context) (store.ViewScope, bool) {
	sc, ok := ctx.Value(viewScopeKey{}).(store.ViewScope)
	return sc, ok
}

// authView: per-IP window -> sign-in guard -> view token check -> per-token
// cap. A wrong or dead token counts as a failed sign-in for the source
// (telemetryguard.go); the token is never logged.
func (s *Server) authView(next http.HandlerFunc) http.Handler {
	return s.rateLimitIP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !s.telemetryGuardGate(w, r) {
			return
		}
		auth := r.Header.Get("Authorization")
		tok := strings.TrimPrefix(auth, "Bearer ")
		if tok == "" || tok == auth {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "missing view token")
			return
		}
		sc, err := s.store.AuthViewToken(r.Context(), tok, s.now())
		if err != nil {
			if errors.Is(err, store.ErrViewTokenInvalid) {
				s.telemetryGuardFailed(r)
				writeErr(w, http.StatusUnauthorized, "view_token_invalid", "this view token is not valid, was revoked, or expired; make a new one in Observer")
				return
			}
			s.log.Error("cloudserver/api: view token check", "err", err)
			writeErr(w, http.StatusInternalServerError, "internal", "token check failed")
			return
		}
		if s.rl != nil && s.rl.device != nil && s.rl.device.limit > 0 {
			ok, retry, err := s.rl.device.allowContext(r.Context(), "view:"+sc.TokenID)
			if err != nil {
				s.log.Error("cloudserver/api: view token rate limiter", "err", err)
				writeRateLimitUnavailable(w)
				return
			}
			if !ok {
				writeRateLimited(w, retry)
				return
			}
		}
		s.telemetryGuardSucceeded(r)
		next(w, r.WithContext(context.WithValue(r.Context(), viewScopeKey{}, sc)))
	}))
}

func (s *Server) userError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrOpsNoInstall):
		writeErr(w, http.StatusNotFound, "not_found", "no such machine among yours")
	case errors.Is(err, store.ErrOpsFilter):
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, store.ErrUserExportTooLarge):
		writeErr(w, http.StatusRequestEntityTooLarge, "export_too_large", err.Error())
	default:
		s.log.Error("cloudserver/api: user telemetry", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "read failed")
	}
}

// userFilter reads from/to/install with the given prefix ("" or "a_"/"b_"
// for the range; install is shared).
func (s *Server) userFilter(r *http.Request, prefix string) (store.OpsFilter, error) {
	q := r.URL.Query()
	return store.ParseOpsFilter(q.Get(prefix+"from"), q.Get(prefix+"to"), strings.TrimSpace(q.Get("install")), s.now())
}

// userGet runs the common shape: scope, filter, build, answer.
func (s *Server) userGet(w http.ResponseWriter, r *http.Request, build func(store.ViewScope, store.OpsFilter) (any, error)) {
	sc, ok := viewScopeFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no view token")
		return
	}
	f, err := s.userFilter(r, "")
	if err != nil {
		s.userError(w, err)
		return
	}
	v, err := build(sc, f)
	if err != nil {
		s.userError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleUserScope(w http.ResponseWriter, r *http.Request) {
	sc, ok := viewScopeFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no view token")
		return
	}
	v, err := s.store.UserScope(r.Context(), sc)
	if err != nil {
		s.userError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleUserOverview(w http.ResponseWriter, r *http.Request) {
	s.userGet(w, r, func(sc store.ViewScope, f store.OpsFilter) (any, error) {
		return s.store.TelemetryUserOverview(r.Context(), sc, f, s.now())
	})
}

func (s *Server) handleUserModels(w http.ResponseWriter, r *http.Request) {
	s.userGet(w, r, func(sc store.ViewScope, f store.OpsFilter) (any, error) {
		return s.store.TelemetryUserModels(r.Context(), sc, f, s.now())
	})
}

func (s *Server) handleUserErrors(w http.ResponseWriter, r *http.Request) {
	s.userGet(w, r, func(sc store.ViewScope, f store.OpsFilter) (any, error) {
		return s.store.TelemetryUserErrors(r.Context(), sc, f, s.now())
	})
}

func (s *Server) handleUserEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.userGet(w, r, func(sc store.ViewScope, f store.OpsFilter) (any, error) {
		return s.store.TelemetryUserEvents(r.Context(), sc, f, strings.TrimSpace(q.Get("event")),
			telemetryAtoi(q.Get("page"), 1), telemetryAtoi(q.Get("per_page"), 0), s.now())
	})
}

func (s *Server) handleUserCompare(w http.ResponseWriter, r *http.Request) {
	sc, ok := viewScopeFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no view token")
		return
	}
	a, err := s.userFilter(r, "a_")
	if err != nil {
		s.userError(w, err)
		return
	}
	b, err := s.userFilter(r, "b_")
	if err != nil {
		s.userError(w, err)
		return
	}
	if r.URL.Query().Get("b_from") == "" && r.URL.Query().Get("b_to") == "" {
		// Default B: the same number of days just before A.
		n := a.To.Sub(a.From) + 24*time.Hour
		b.To = a.From.AddDate(0, 0, -1)
		b.From = b.To.Add(-n + 24*time.Hour)
	}
	v, err := s.store.TelemetryUserCompare(r.Context(), sc, a, b, s.now())
	if err != nil {
		s.userError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// handleUserExport writes the token's events in range as CSV (default) or
// JSON, as a download.
func (s *Server) handleUserExport(w http.ResponseWriter, r *http.Request) {
	sc, ok := viewScopeFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no view token")
		return
	}
	f, err := s.userFilter(r, "")
	if err != nil {
		s.userError(w, err)
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		writeErr(w, http.StatusBadRequest, "bad_request", "format is csv or json")
		return
	}
	event := strings.TrimSpace(r.URL.Query().Get("event"))
	name := "telemetry-" + f.From.Format("2006-01-02") + "-to-" + f.To.Format("2006-01-02") + "." + format
	started := false
	start := func(ctype string) {
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.WriteHeader(http.StatusOK)
		started = true
	}
	var emit func(store.UserEvent) error
	var machines func([]store.UserMachine) error
	var finish func() error
	if format == "csv" {
		cw := csv.NewWriter(w)
		machines = func([]store.UserMachine) error {
			start("text/csv; charset=utf-8")
			return cw.Write([]string{"install_id", "seq", "event", "event_ts", "received_at", "fields"})
		}
		emit = func(e store.UserEvent) error {
			return cw.Write([]string{
				e.InstallID, strconv.FormatInt(e.Seq, 10), e.Event,
				e.EventTS.UTC().Format(time.RFC3339Nano), e.ReceivedAt.UTC().Format(time.RFC3339Nano), string(e.Fields),
			})
		}
		finish = func() error { cw.Flush(); return cw.Error() }
	} else {
		n := 0
		machines = func(ms []store.UserMachine) error {
			start("application/json")
			head, _ := json.Marshal(map[string]any{"filter": f, "event_filter": event, "token": sc, "machines": ms})
			_, err := w.Write(append(head[:len(head)-1], []byte(`,"events":[`)...))
			return err
		}
		emit = func(e store.UserEvent) error {
			b, _ := json.Marshal(e)
			if n > 0 {
				b = append([]byte{','}, b...)
			}
			n++
			_, err := w.Write(b)
			return err
		}
		finish = func() error { _, err := w.Write([]byte("]}\n")); return err }
	}
	err = s.store.TelemetryUserExport(r.Context(), sc, f, event, machines, emit)
	if err != nil {
		if started {
			s.log.Error("cloudserver/api: user telemetry export (after start)", "err", err)
			return
		}
		s.userError(w, err)
		return
	}
	if err := finish(); err != nil {
		s.log.Error("cloudserver/api: user telemetry export finish", "err", err)
	}
}

func (s *Server) handleUserTokens(w http.ResponseWriter, r *http.Request) {
	sc, ok := viewScopeFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no view token")
		return
	}
	ts, err := s.store.ListViewTokensFor(r.Context(), sc)
	if err != nil {
		s.userError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"install_id": sc.Install, "tokens": ts})
}

// handleUserTokenRevoke revokes the token in use (DELETE
// /v1/me/telemetry/token: Sign out, or its own id). Another token's id is
// 403: a view token cannot revoke its siblings.
func (s *Server) handleUserTokenRevoke(w http.ResponseWriter, r *http.Request) {
	sc, ok := viewScopeFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no view token")
		return
	}
	id := r.PathValue("id")
	err := s.store.RevokeViewTokenFor(r.Context(), sc, id)
	switch {
	case errors.Is(err, store.ErrViewTokenSibling):
		writeErr(w, http.StatusForbidden, "forbidden", "a view token can revoke only itself; revoke other tokens on the machine that made them")
		return
	case errors.Is(err, store.ErrViewTokenNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "this view token was already revoked")
		return
	case err != nil:
		s.userError(w, err)
		return
	}
	if id == "" {
		id = sc.TokenID
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": id, "self": id == sc.TokenID})
}
