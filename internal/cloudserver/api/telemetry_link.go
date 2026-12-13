package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/telemetryweb"
)

// telemetry_link.go links a person's machines on the anonymous telemetry
// lane (fork step F006; ported from observer_reporter 0007, 2026-12-03).
//
//	GET    /v1/telemetry/link                    this install's group      (token + proof)
//	POST   /v1/telemetry/link                    issue a new code          (token + proof)
//	POST   /v1/telemetry/link/join               join with a code          (token + proof, sign-in guard)
//	DELETE /v1/telemetry/link                    leave the group           (token + proof)
//	DELETE /v1/telemetry/link/machines/{install} remove another member     (token + proof; replaces the code)
//	POST   /v1/link/view                         group view for a code     (per-IP limited, sign-in guard)
//	GET    /machines/                            the web page              (static, strict CSP)
//
// The code is only ever read from a request body, never a URL, so it stays
// out of access logs. A code lets a holder join and view; it never
// authenticates an install (joining still needs the install's own token and
// proof). Every route mounts only while the lane is on (telemetry.go).

// telemetryLinkFeature is the /v1/telemetry/config capability that says the
// link routes are served (cloudclient.TelemetryLinkFeature).
const telemetryLinkFeature = "link"

func (s *Server) handleLinkState(w http.ResponseWriter, r *http.Request) {
	p, ok := telemetryPrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no telemetry principal")
		return
	}
	v, err := s.store.LinkViewForInstall(r.Context(), p.InstallID, s.now())
	if err != nil {
		s.log.Error("cloudserver/api: telemetry link state", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "link state failed")
		return
	}
	writeJSON(w, http.StatusOK, linkAnswer(p.InstallID, "", v))
}

func (s *Server) handleLinkIssue(w http.ResponseWriter, r *http.Request) {
	p, ok := telemetryPrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no telemetry principal")
		return
	}
	code, err := s.store.IssueLinkCode(r.Context(), p.InstallID, s.now())
	if err != nil {
		s.log.Error("cloudserver/api: telemetry link issue", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not issue a link code")
		return
	}
	v, err := s.store.LinkViewForInstall(r.Context(), p.InstallID, s.now())
	if err != nil {
		s.log.Error("cloudserver/api: telemetry link issue view", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "link state failed")
		return
	}
	writeJSON(w, http.StatusOK, linkAnswer(p.InstallID, code, v))
}

func (s *Server) handleLinkJoin(w http.ResponseWriter, r *http.Request) {
	p, ok := telemetryPrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no telemetry principal")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	// A wrong code is a failed sign-in for the joining install and for its
	// network source (telemetryguard.go): an install cannot guess codes
	// without limit, and neither can one source spread its guesses over
	// many installs.
	ikey := guardInstallKey(p.InstallID)
	if !s.telemetryGuardGateKey(w, r, ikey) {
		return
	}
	nkey, nok := guardKey(r)
	if nok && !s.telemetryGuardGateKey(w, r, nkey) {
		return
	}
	err := s.store.JoinLinkGroup(r.Context(), p.InstallID, req.Code, s.now())
	switch {
	case errors.Is(err, store.ErrLinkCodeInvalid):
		s.telemetryGuardFailedKey(r, ikey)
		if nok {
			s.telemetryGuardFailedKey(r, nkey)
		}
		writeErr(w, http.StatusNotFound, "link_code_invalid", "that link code is not valid, or it was replaced by a newer one")
		return
	case err != nil:
		s.log.Error("cloudserver/api: telemetry link join", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "join failed")
		return
	}
	v, err := s.store.LinkViewForInstall(r.Context(), p.InstallID, s.now())
	if err != nil {
		s.log.Error("cloudserver/api: telemetry link join view", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "link state failed")
		return
	}
	writeJSON(w, http.StatusOK, linkAnswer(p.InstallID, "", v))
}

func (s *Server) handleLinkLeave(w http.ResponseWriter, r *http.Request) {
	p, ok := telemetryPrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no telemetry principal")
		return
	}
	if err := s.store.LeaveLinkGroup(r.Context(), p.InstallID); err != nil {
		s.log.Error("cloudserver/api: telemetry link leave", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "leave failed")
		return
	}
	writeJSON(w, http.StatusOK, linkAnswer(p.InstallID, "", store.LinkGroupView{Days: store.LinkSummaryDays, Machines: []store.LinkMachine{}}))
}

func (s *Server) handleLinkRemove(w http.ResponseWriter, r *http.Request) {
	p, ok := telemetryPrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no telemetry principal")
		return
	}
	target := r.PathValue("install")
	if target == p.InstallID {
		writeErr(w, http.StatusBadRequest, "bad_request", "to unlink this machine, leave the group")
		return
	}
	code, err := s.store.RemoveLinkMember(r.Context(), p.InstallID, target, s.now())
	switch {
	case errors.Is(err, store.ErrLinkNotMember):
		writeErr(w, http.StatusNotFound, "not_found", "that machine is not linked with this one")
		return
	case err != nil:
		s.log.Error("cloudserver/api: telemetry link remove", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "remove failed")
		return
	}
	v, err := s.store.LinkViewForInstall(r.Context(), p.InstallID, s.now())
	if err != nil {
		s.log.Error("cloudserver/api: telemetry link remove view", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "link state failed")
		return
	}
	// The removal replaced the group's code in the same transaction, so the
	// removed machine cannot rejoin with the code it knew; the new one is
	// on this answer only.
	writeJSON(w, http.StatusOK, linkAnswer(p.InstallID, code, v))
}

// handleLinkView is the web page's read: the group's per-machine usage
// summaries (counts, tools, models; no prompts, paths or argv) for whoever
// holds its current code.
func (s *Server) handleLinkView(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if !s.telemetryGuardGate(w, r) {
		return
	}
	v, err := s.store.LinkViewForCode(r.Context(), req.Code, s.now())
	switch {
	case errors.Is(err, store.ErrLinkCodeInvalid):
		s.telemetryGuardFailed(r)
		writeErr(w, http.StatusNotFound, "link_code_invalid", "that link code is not valid, or it was replaced by a newer one")
		return
	case err != nil:
		s.log.Error("cloudserver/api: telemetry link view", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "view failed")
		return
	}
	s.telemetryGuardSucceeded(r)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, v)
}

// linkAnswer is the member-side answer: the group view, which machine is the
// caller, and the raw code only on the answer that issued it.
func linkAnswer(self, code string, v store.LinkGroupView) map[string]any {
	out := map[string]any{
		"linked":      v.Linked,
		"self":        self,
		"days":        v.Days,
		"machines":    v.Machines,
		"code_hint":   v.CodeHint,
		"view_path":   telemetryweb.MachinesPath,
		"code_set_at": v.CodeSet,
	}
	if code != "" {
		out["code"] = code
	}
	return out
}
