//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sdkapptoken"
	"github.com/marmutapp/superbased-observer/internal/sdksandbox"
)

// sdk_sandbox_routes.go is the HTTP face of the SDK sandbox facility
// (sdk_sandbox.go). Two kinds of route, all owner-local (the loopback
// listener only):
//
// The app's routes (an app process, never a browser), each with the app
// token in the Authorization header only (Bearer sbat1_...):
//
//   - GET    /api/sdk/sandbox/status
//   - POST   /api/sdk/sandbox/boxes               {profile, min_isolation, network, ttl_seconds, run_id}
//   - POST   /api/sdk/sandbox/boxes/{id}/extend   {ttl_seconds}
//   - PUT    /api/sdk/sandbox/boxes/{id}/files    {files: [{path, content | content_b64, mode}]}
//   - GET    /api/sdk/sandbox/boxes/{id}/files?path=&max=
//   - POST   /api/sdk/sandbox/boxes/{id}/exec     {argv | code, runtime, env, stream, limits}
//   - DELETE /api/sdk/sandbox/boxes/{id}
//   - POST   /api/sdk/sandbox/run                 one-shot {code, runtime, files, profile, ...}
//
// A request a browser sent (Origin, Referer, Sec-Fetch-Site, -Dest or
// -User) is refused: a web page never drives a sandbox, even from this
// machine. A query that carries an app token is refused too, so a token
// never sits in a URL.
//
// The dashboard's routes (Terminals > Settings > Sandboxes, the App
// sandbox tokens card), which never show a
// token after its mint or its hash:
//
//   - GET    /api/sdk/apps                        the apps, their open boxes and runs, and the backends that can hold app boxes
//   - POST   /api/sdk/apps/mint                   {name, profiles, consent: true}
//   - POST   /api/sdk/apps/{id}/revoke
//   - POST   /api/sdk/apps/{id}/consent           {consent: true}
//
// The writes need the confirm token and are a person's call: one an AI
// agent's process sent is refused here and by guard rule R-165.

// sdkSandboxBodyMax bounds a request body (files carry up to MaxTotalBytes,
// base64 a third more).
const sdkSandboxBodyMax = sdksandbox.MaxTotalBytes*4/3 + 64<<10

// sdkSandboxRoutes are the facility's routes (nil when the observer dir
// cannot be found), with its tick started for the daemon's life (ctx).
// Until an app box record exists the tick reads one directory and calls
// no node.
func sdkSandboxRoutes(ctx context.Context, configPath string, caller func(context.Context, netip.AddrPort, netip.AddrPort) (string, string)) []dashapi.ExtraRoute {
	dir, err := hostedObserverDir()
	if err != nil {
		return nil
	}
	s := newSDKSandbox(configPath, dir, hostedCaller(caller))
	s.start(ctx)
	return s.appRoutes()
}

// appRoutes are the facility's routes over s. The name is not "routes":
// tests/invariant's hook-path walk follows methods by name, and the hook
// maintenance loop calls a func field named routes, so a method of that
// name would join the hook command to everything the routes reach.
func (s *sdkSandbox) appRoutes() []dashapi.ExtraRoute {
	sec := dashapi.Section("terminals")
	app := func(pattern string, h func(http.ResponseWriter, *http.Request, sdkApp)) dashapi.ExtraRoute {
		return dashapi.ExtraRoute{Pattern: pattern, Capability: dashapi.CapabilityLocal, Handler: s.appGate(h)}
	}
	dash := func(pattern string, h http.HandlerFunc) dashapi.ExtraRoute {
		return dashapi.ExtraRoute{Pattern: pattern, Capability: dashapi.CapabilityLocal, Section: sec, Handler: s.dashGate(h)}
	}
	const sb = "/api/sdk/sandbox"
	return []dashapi.ExtraRoute{
		app("GET "+sb+"/status", s.statusHandler),
		app("POST "+sb+"/boxes", s.createHandler),
		app("POST "+sb+"/boxes/{id}/extend", s.extendHandler),
		app("PUT "+sb+"/boxes/{id}/files", s.writeHandler),
		app("GET "+sb+"/boxes/{id}/files", s.readHandler),
		app("POST "+sb+"/boxes/{id}/exec", s.execHandler),
		app("DELETE "+sb+"/boxes/{id}", s.deleteHandler),
		app("POST "+sb+"/run", s.runHandler),
		dash("GET /api/sdk/apps", s.listHandler),
		dash("POST /api/sdk/apps/mint", s.mintHandler),
		dash("POST /api/sdk/apps/{id}/revoke", s.revokeHandler),
		dash("POST /api/sdk/apps/{id}/consent", s.consentHandler),
	}
}

// writeRefusal answers a refusal envelope.
func writeRefusal(w http.ResponseWriter, ref *sdksandbox.Refusal) {
	sdkJSON(w, ref.Status, map[string]any{"error": ref.Code, "message": ref.Message, "api_version": sdksandbox.APIVersion})
}

// sdkJSON answers JSON, never cached.
func sdkJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// browserMarked reports a request a browser sent: an Origin, a Referer, or
// Sec-Fetch-Site, Sec-Fetch-Dest or Sec-Fetch-User (a browser sets them on
// every fetch and navigation, and a page cannot unset them). Not
// Sec-Fetch-Mode: Node's own fetch sends "Sec-Fetch-Mode: cors" on every
// request, so an SDK in Node carries it.
func browserMarked(r *http.Request) bool {
	for _, h := range []string{"Origin", "Referer", "Sec-Fetch-Site", "Sec-Fetch-Dest", "Sec-Fetch-User"} {
		if r.Header.Get(h) != "" {
			return true
		}
	}
	return false
}

// errBrowser refuses a browser; errTokenInURL a token in a URL.
var (
	errBrowser    = sdksandbox.Refuse(403, sdksandbox.CodeBrowserRefused, "The sandbox routes answer apps, not web pages: this request came from a browser.")
	errTokenInURL = sdksandbox.Refuse(400, sdksandbox.CodeBadRequest, "An app token is never sent in a URL. Send it in the Authorization header only, and mint a new token: this one may be in a log.")
)

// appGate checks the browser marks, the URL, the facility and the app
// token, in that order.
func (s *sdkSandbox) appGate(h func(http.ResponseWriter, *http.Request, sdkApp)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if browserMarked(r) {
			writeRefusal(w, errBrowser)
			return
		}
		if sdkapptoken.LooksLikeToken(r.URL.RawQuery) {
			writeRefusal(w, errTokenInURL)
			return
		}
		a, ref := s.authorize(sdkapptoken.Bearer(r.Header.Get("Authorization")))
		if ref != nil {
			writeRefusal(w, ref)
			return
		}
		h(w, r, a)
	}
}

// dashGate checks the facility for the dashboard's routes, and for a write
// the confirm token and that no AI agent's process sent it.
func (s *sdkSandbox) dashGate(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, on := s.load(); !on {
			writeRefusal(w, sdksandbox.Off())
			return
		}
		if r.Method != http.MethodGet {
			if !hostedConfirmed(w, r) || s.agentRefused(w, r) {
				return
			}
		}
		h(w, r)
	}
}

// agentRefused refuses a token write an AI agent's process sent: minting a
// token and agreeing that code leaves this machine are a person's call.
func (s *sdkSandbox) agentRefused(w http.ResponseWriter, r *http.Request) bool {
	if s.caller == nil {
		return false
	}
	client, server := hostedRequestEnds(r)
	if who, _ := s.caller(r.Context(), client, server); who != dashapi.InitiatorAgent {
		return false
	}
	sdkJSON(w, http.StatusForbidden, map[string]any{
		"error":   "agent_initiated",
		"message": "An AI agent asked to mint, revoke or consent for an app token. Only a person does that, on this page or with `observer apps sandbox token`.",
	})
	return true
}

// readBody decodes a JSON body strictly.
func readBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, sdkSandboxBodyMax))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeRefusal(w, sdksandbox.BadRequest("The request body is not the JSON this route takes."))
		return false
	}
	return true
}

// statusHandler answers where the app stands. With the machine's sandbox
// switch off in the effective block, sandbox_off says why no box is made
// (the words a create is refused with); the key is absent otherwise.
func (s *sdkSandbox) statusHandler(w http.ResponseWriter, _ *http.Request, a sdkApp) {
	u, err := s.usage(a.rec.ID)
	if err != nil {
		writeRefusal(w, unavailable(err))
		return
	}
	backend := ""
	if t, ref := sdkResolve(a.cfg); ref == nil {
		backend = t.Backend
	}
	out := map[string]any{
		"app_id": a.rec.ID, "name": a.rec.Name, "status": a.rec.Status, "backend": backend,
		"profiles_allowed": a.rec.Profiles, "quota": a.limits.quota, "usage": u, "runtimes": sdksandbox.Runtimes(),
		"lifetime": map[string]int{
			"default_seconds": int(a.limits.life.Step / time.Second), "max_seconds": int(a.limits.life.Max / time.Second),
		},
		"api_version": sdksandbox.APIVersion,
	}
	if off := sdkSwitchedOff(a.cfg); off != nil {
		out["sandbox_off"] = off.Message
	}
	sdkJSON(w, http.StatusOK, out)
}

// createHandler creates a box.
func (s *sdkSandbox) createHandler(w http.ResponseWriter, r *http.Request, a sdkApp) {
	var body sdksandbox.CreateRequest
	if !readBody(w, r, &body) {
		return
	}
	in, ref := sdksandbox.CheckCreate(body, a.limits.life)
	if ref != nil {
		writeRefusal(w, ref)
		return
	}
	box, ref := s.createBox(r.Context(), a, in)
	if ref != nil {
		writeRefusal(w, ref)
		return
	}
	sdkJSON(w, http.StatusCreated, map[string]any{"box": box, "api_version": sdksandbox.APIVersion})
}

// extendHandler extends a box.
func (s *sdkSandbox) extendHandler(w http.ResponseWriter, r *http.Request, a sdkApp) {
	var body sdksandbox.ExtendRequest
	if !readBody(w, r, &body) {
		return
	}
	box, ref := s.extendBox(r.Context(), a, r.PathValue("id"), body.TTLSeconds)
	if ref != nil {
		writeRefusal(w, ref)
		return
	}
	sdkJSON(w, http.StatusOK, map[string]any{"box": box, "api_version": sdksandbox.APIVersion})
}

// writeHandler writes files.
func (s *sdkSandbox) writeHandler(w http.ResponseWriter, r *http.Request, a sdkApp) {
	var body sdksandbox.WriteFilesRequest
	if !readBody(w, r, &body) {
		return
	}
	files, ref := sdksandbox.CheckFiles(body.Files, base64.StdEncoding.DecodeString)
	if ref != nil {
		writeRefusal(w, ref)
		return
	}
	if ref := s.writeFiles(r.Context(), a, r.PathValue("id"), files); ref != nil {
		writeRefusal(w, ref)
		return
	}
	sdkJSON(w, http.StatusOK, map[string]any{"written": len(files), "api_version": sdksandbox.APIVersion})
}

// readHandler reads a file.
func (s *sdkSandbox) readHandler(w http.ResponseWriter, r *http.Request, a sdkApp) {
	p, ref := sdksandbox.BoxPath(r.URL.Query().Get("path"))
	if ref != nil {
		writeRefusal(w, ref)
		return
	}
	limit := int64(sdksandbox.MaxReadBytes)
	if v := r.URL.Query().Get("max"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			writeRefusal(w, sdksandbox.BadRequest("max must be a positive number of bytes."))
			return
		}
		limit = min(n, limit)
	}
	b, ref := s.readFile(r.Context(), a, r.PathValue("id"), p, limit)
	if ref != nil {
		writeRefusal(w, ref)
		return
	}
	// The file comes whole (one over the limit is refused, too_large), so
	// size is the file's size.
	sdkJSON(w, http.StatusOK, map[string]any{
		"path": r.URL.Query().Get("path"), "content_b64": base64.StdEncoding.EncodeToString(b), "size": len(b),
		"api_version": sdksandbox.APIVersion,
	})
}

// deleteHandler deletes a box.
func (s *sdkSandbox) deleteHandler(w http.ResponseWriter, r *http.Request, a sdkApp) {
	if ref := s.deleteBox(r.Context(), a, r.PathValue("id"), sdkEndStopped); ref != nil {
		writeRefusal(w, ref)
		return
	}
	sdkJSON(w, http.StatusOK, map[string]any{"deleted": true, "api_version": sdksandbox.APIVersion})
}

// execHandler runs in a box; with stream, the output comes back as NDJSON
// events (stdout, stderr, then exit or error).
func (s *sdkSandbox) execHandler(w http.ResponseWriter, r *http.Request, a sdkApp) {
	var body sdksandbox.ExecRequest
	if !readBody(w, r, &body) {
		return
	}
	ex, ref := sdksandbox.CheckExec(body)
	if ref != nil {
		writeRefusal(w, ref)
		return
	}
	id := r.PathValue("id")
	if !ex.Stream {
		res, ref := s.run(r.Context(), a, id, ex, nil)
		if ref != nil {
			writeRefusal(w, ref)
			return
		}
		sdkJSON(w, http.StatusOK, map[string]any{"result": res, "api_version": sdksandbox.APIVersion})
		return
	}
	if s.box(a.rec.ID, id) == nil {
		writeRefusal(w, errNoBox)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	bw := bufio.NewWriter(w)
	var mu sync.Mutex
	emit := func(ev sdksandbox.Event) {
		b, err := json.Marshal(ev)
		if err != nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		_, _ = bw.Write(append(b, '\n'))
		_ = bw.Flush()
		if flusher != nil {
			flusher.Flush()
		}
	}
	res, ref := s.run(r.Context(), a, id, ex, func(stream string, chunk []byte) {
		emit(sdksandbox.Event{Type: stream, Data: string(chunk)})
	})
	if ref != nil {
		emit(sdksandbox.Event{Type: sdksandbox.EventError, Error: ref.Code, Message: ref.Message})
		return
	}
	// The output went out as it came; the exit event carries the rest.
	res.Stdout, res.Stderr = "", ""
	emit(sdksandbox.Event{Type: sdksandbox.EventExit, Result: &res})
}

// runHandler is the one-shot run.
func (s *sdkSandbox) runHandler(w http.ResponseWriter, r *http.Request, a sdkApp) {
	var body sdksandbox.RunCodeRequest
	if !readBody(w, r, &body) {
		return
	}
	in, ref := sdksandbox.CheckCreate(body.CreateRequest, a.limits.life)
	if ref != nil {
		writeRefusal(w, ref)
		return
	}
	ex, ref := sdksandbox.CheckExec(sdksandbox.ExecRequest{Code: body.Code, Runtime: body.Runtime, Limits: body.Limits, Env: body.Env})
	if ref != nil {
		writeRefusal(w, ref)
		return
	}
	var files []sdksandbox.File
	if len(body.Files) > 0 {
		if files, ref = sdksandbox.CheckFiles(body.Files, base64.StdEncoding.DecodeString); ref != nil {
			writeRefusal(w, ref)
			return
		}
	}
	res, ref := s.runCode(r.Context(), a, in, files, ex)
	if ref != nil {
		writeRefusal(w, ref)
		return
	}
	sdkJSON(w, http.StatusOK, map[string]any{"result": res, "api_version": sdksandbox.APIVersion})
}

// ---- the dashboard's routes ----------------------------------------------

// sdkAppView is one app on the dashboard and in `token list`: never the
// token or its hash.
type sdkAppView struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Scopes          []string `json:"scopes"`
	Profiles        []string `json:"profiles"`
	Status          string   `json:"status"`
	MintedBy        string   `json:"minted_by"`
	CreatedAt       string   `json:"created_at"`
	RevokedAt       string   `json:"revoked_at,omitempty"`
	LastUsedAt      string   `json:"last_used_at,omitempty"`
	OpenBoxes       int      `json:"open_boxes"`
	BoxMinutesToday int      `json:"box_minutes_today"`
	// ConsentNeeded: the app is active and its consent does not name the
	// backend and node its boxes would be built on now.
	ConsentNeeded bool   `json:"consent_needed"`
	ConsentAt     string `json:"consent_at,omitempty"`
}

// sdkTime formats a time for a view ("" for zero).
func sdkTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// sdkAppViews are the apps as shown, newest first, with the target in
// force (ok false when none).
func sdkAppViews(f sdkAppsFile, t sdkTarget, ok bool, now time.Time) []sdkAppView {
	out := make([]sdkAppView, 0, len(f.Apps))
	day := sandboxremote.DayOf(now)
	for i := len(f.Apps) - 1; i >= 0; i-- {
		a := f.Apps[i]
		v := sdkAppView{
			ID: a.ID, Name: a.Name, Scopes: a.Scopes, Profiles: a.Profiles, Status: string(a.Status), MintedBy: a.MintedBy,
			CreatedAt: sdkTime(a.CreatedAt), RevokedAt: sdkTime(a.RevokedAt), LastUsedAt: sdkTime(a.LastUsedAt),
			BoxMinutesToday: f.minutesOn(a.ID, day),
			ConsentNeeded:   a.Status == sdkapptoken.StatusActive && (!ok || !t.consented(a.Consent)),
		}
		if a.Consent != nil {
			v.ConsentAt = sdkTime(a.Consent.At)
		}
		for _, r := range f.Runs {
			if r.App == a.ID && r.EndedAt.IsZero() && r.BoxID != "" {
				v.OpenBoxes++
			}
		}
		out = append(out, v)
	}
	return out
}

// sdkRunViews are the runs, newest first, optionally of one app.
func sdkRunViews(f sdkAppsFile, appID string) []sdkRunRecord {
	out := []sdkRunRecord{}
	for i := len(f.Runs) - 1; i >= 0; i-- {
		if appID == "" || f.Runs[i].App == appID {
			out = append(out, f.Runs[i])
		}
	}
	return out
}

// listHandler lists the apps and the runs for the dashboard.
func (s *sdkSandbox) listHandler(w http.ResponseWriter, r *http.Request) {
	confirm := hostedConfirmToken(w, r)
	s.reap()
	cfg, _ := s.load()
	f, err := sdkReadApps(s.observerDir)
	if err != nil {
		writeRefusal(w, unavailable(err))
		return
	}
	s.dropRevoked(f)
	t, ref := sdkResolve(cfg)
	why := ""
	if ref != nil {
		why = ref.Message
	}
	if off := sdkSwitchedOff(cfg); off != nil && why == "" {
		why = off.Message
	}
	limits := sdkLimitsFor(cfg)
	sdkJSON(w, http.StatusOK, map[string]any{
		"apps": sdkAppViews(f, t, ref == nil, s.now()), "runs": sdkRunViews(f, ""),
		"backend": t.Backend, "node": t.Endpoint, "backend_problem": why, "backend_choices": sdkBackendChoices(cfg),
		"consent_text": sdkConsentText("<app>", t),
		"quota":        limits.quota, "lifetime_seconds": int(limits.life.Step / time.Second), "max_lifetime_seconds": int(limits.life.Max / time.Second),
		"confirm_token": confirm,
	})
}

// mintHandler mints a token for a person on the dashboard. The consent is
// required: the person ticks it on the page, after reading the text.
func (s *sdkSandbox) mintHandler(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name     string   `json:"name"`
		Profiles []string `json:"profiles"`
		Consent  bool     `json:"consent"`
	}
	if !readBody(w, r, &body) {
		return
	}
	cfg, _ := s.load()
	t, ref := sdkResolve(cfg)
	if ref != nil {
		writeRefusal(w, ref)
		return
	}
	if !body.Consent {
		writeRefusal(w, sdksandbox.Refuse(409, sdksandbox.CodeConsentRequired, "Agree that the app's files and code leave this machine for %s before you mint its token.", t.Endpoint))
		return
	}
	tok, app, err := sdkMint(s.observerDir, sdkapptoken.MintRequest{
		Name: strings.TrimSpace(body.Name), Profiles: body.Profiles, By: sdkapptoken.MintedByDashboard,
	}, &t, s.now())
	if err != nil {
		var ref *sdksandbox.Refusal
		if !errors.As(err, &ref) {
			ref = sdksandbox.BadRequest("%s", sdksandbox.Sentence(err.Error()))
		}
		writeRefusal(w, ref)
		return
	}
	sdkJSON(w, http.StatusCreated, map[string]any{
		"app_id": app.ID, "name": app.Name, "token": tok, "env": sdkapptoken.EnvName,
		"message": "Copy this token now: it is shown once and only its hash is kept. Give it to the app as " + sdkapptoken.EnvName + ".",
	})
}

// revokeHandler revokes an app's token and deletes its open boxes.
func (s *sdkSandbox) revokeHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := sdkRevoke(s.observerDir, id, s.now()); err != nil {
		writeRefusal(w, asRefusal(err))
		return
	}
	s.background(func() { s.deleteAppBoxes(id) })
	sdkJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// consentHandler records a person's consent again for an app on the node
// in force now.
func (s *sdkSandbox) consentHandler(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Consent bool `json:"consent"`
	}
	if !readBody(w, r, &body) {
		return
	}
	if !body.Consent {
		writeRefusal(w, sdksandbox.BadRequest("Send consent: true to agree."))
		return
	}
	cfg, _ := s.load()
	t, ref := sdkResolve(cfg)
	if ref != nil {
		writeRefusal(w, ref)
		return
	}
	if err := sdkRecordConsent(s.observerDir, r.PathValue("id"), t, sdkapptoken.MintedByDashboard, s.now()); err != nil {
		writeRefusal(w, asRefusal(err))
		return
	}
	sdkJSON(w, http.StatusOK, map[string]any{"ok": true})
}
