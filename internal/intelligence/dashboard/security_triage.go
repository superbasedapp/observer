//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sectriage"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_triage.go serves the Findings tab's sorting card (lane S4, plan
// docs/plans/security-gap-closure-plan-2026-12-15.md section 3 S4; ledger
// TRIAGE-1), through the injected seam (Options.SecurityTriage), so the
// dashboard never links the judge client:
//
//   - GET /api/security/triage[?project=<root hash>]: the selection, the
//     configured model and where it sends code, the accept and its text,
//     the release gate, the run in progress and the confirm token; for a
//     named project, what a run would send (nothing is sent) and its last
//     run, sorted, with what was not sorted and why.
//   - POST /api/security/triage/accept: turns sorting on for the configured
//     model and address (surface dashboard).
//   - POST /api/security/triage/revoke: turns it off.
//   - POST /api/security/triage/run {project}: starts one run on the
//     project in the background, one at a time.
//
// All owner-local with the confirm token on every POST; guard rule R-165
// denies an agent the prefix. 404 unless security.feedback is selected.

// securityTriageBodyMax bounds a POST body.
const securityTriageBodyMax = 8 << 10

// securityTriageProjectJS is one project's part of the GET.
type securityTriageProjectJS struct {
	ProjectRootHash string             `json:"project_root_hash"`
	Name            string             `json:"name"`
	Preview         *sectriage.Preview `json:"preview,omitempty"`
	PreviewError    string             `json:"preview_error,omitempty"`
	Last            *sectriage.Run     `json:"last,omitempty"`
}

// securityTriageView is GET /api/security/triage.
type securityTriageView struct {
	State        dashapi.TriageState      `json:"state"`
	ConfirmToken string                   `json:"confirm_token"`
	Project      *securityTriageProjectJS `json:"project,omitempty"`
}

// securityTriageProjectRoot resolves a root hash through the dashboard's
// own project index; ok false for a hash no stored project names.
func (s *Server) securityTriageProjectRoot(ctx context.Context, hash string) (root, name string, ok bool, err error) {
	if hash == "" {
		return "", "", false, nil
	}
	index, err := securityProjectIndex(ctx, store.New(s.db()))
	if err != nil {
		return "", "", false, err
	}
	ref, found := index[hash]
	if !found || ref.Root == "" {
		return "", "", false, nil
	}
	return ref.Root, securityProjectName(ref), true, nil
}

// securityTriageSeam returns the seam and its state, or answers 404 itself.
func (s *Server) securityTriageSeam(w http.ResponseWriter, r *http.Request) (*dashapi.SecurityTriage, dashapi.TriageState, bool) {
	seam := s.opts.SecurityTriage
	if seam == nil || seam.State == nil {
		writeCompiledOut(w, "security.feedback")
		return nil, dashapi.TriageState{}, false
	}
	st := seam.State(r.Context())
	if !st.Selected {
		writeJSONStatus(w, http.StatusNotFound, map[string]string{
			"error":  "not_selected",
			"detail": "the security.feedback component is not selected: add it under [components]",
		})
		return nil, st, false
	}
	return seam, st, true
}

func (s *Server) handleSecurityTriage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	seam, st, ok := s.securityTriageSeam(w, r)
	if !ok {
		return
	}
	view := securityTriageView{State: st, ConfirmToken: setConfirmCookie(w, r)}
	if hash := r.URL.Query().Get("project"); hash != "" {
		root, name, found, err := s.securityTriageProjectRoot(r.Context(), hash)
		if err != nil {
			writeErr(w, err)
			return
		}
		if !found {
			writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "unknown_project"})
			return
		}
		p := &securityTriageProjectJS{ProjectRootHash: hash, Name: name}
		if seam.Preview != nil && st.Model != "" {
			pv, err := seam.Preview(r.Context(), root)
			if err != nil {
				p.PreviewError = err.Error()
			} else {
				p.Preview = &pv
			}
		}
		if seam.Last != nil {
			last, err := seam.Last(r.Context(), root)
			if err != nil {
				writeErr(w, err)
				return
			}
			p.Last = last
		}
		view.Project = p
	}
	writeJSON(w, view)
}

// handleSecurityTriageConsent serves accept (on) and revoke (off).
func (s *Server) handleSecurityTriageConsent(on bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireConfirmToken(w, r) {
			return
		}
		seam, _, ok := s.securityTriageSeam(w, r)
		if !ok {
			return
		}
		act := seam.Revoke
		if on {
			act = seam.Accept
		}
		if act == nil {
			writeCompiledOut(w, "security.feedback")
			return
		}
		if err := act(r.Context()); err != nil {
			writeSecurityTriageErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"state": seam.State(r.Context())})
	}
}

func (s *Server) handleSecurityTriageAccept(w http.ResponseWriter, r *http.Request) {
	s.handleSecurityTriageConsent(true)(w, r)
}

func (s *Server) handleSecurityTriageRevoke(w http.ResponseWriter, r *http.Request) {
	s.handleSecurityTriageConsent(false)(w, r)
}

// handleSecurityTriageStop stops the run in progress; the answers it
// already has are kept and the rest are listed as not sorted.
func (s *Server) handleSecurityTriageStop(w http.ResponseWriter, r *http.Request) {
	if !requireConfirmToken(w, r) {
		return
	}
	seam, _, ok := s.securityTriageSeam(w, r)
	if !ok {
		return
	}
	if seam.Stop == nil {
		writeCompiledOut(w, "security.feedback")
		return
	}
	stopped, err := seam.Stop(r.Context())
	if err != nil {
		writeSecurityTriageErr(w, err)
		return
	}
	writeJSON(w, map[string]any{"stopped": stopped, "state": seam.State(r.Context())})
}

func (s *Server) handleSecurityTriageRun(w http.ResponseWriter, r *http.Request) {
	if !requireConfirmToken(w, r) {
		return
	}
	seam, _, ok := s.securityTriageSeam(w, r)
	if !ok {
		return
	}
	if seam.Start == nil {
		writeCompiledOut(w, "security.feedback")
		return
	}
	var req struct {
		Project string `json:"project"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securityTriageBodyMax)).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad_body", "detail": err.Error()})
		return
	}
	root, _, found, err := s.securityTriageProjectRoot(r.Context(), req.Project)
	if err != nil {
		writeErr(w, err)
		return
	}
	if !found {
		writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "unknown_project", "detail": "name a project this dashboard knows"})
		return
	}
	if err := seam.Start(r.Context(), root); err != nil {
		writeSecurityTriageErr(w, err)
		return
	}
	writeJSONStatus(w, http.StatusAccepted, map[string]any{"started": true, "state": seam.State(r.Context())})
}

// securityTriageErrRows map the seam's refusals to their status, walked
// top-down; anything else is a 500.
var securityTriageErrRows = []struct {
	err    error
	status int
	code   string
}{
	{dashapi.ErrTriageNotSelected, http.StatusNotFound, "not_selected"},
	{dashapi.ErrTriageNoJudge, http.StatusConflict, "no_model"},
	{dashapi.ErrTriageNotAccepted, http.StatusConflict, "not_accepted"},
	{dashapi.ErrTriageBusy, http.StatusConflict, "busy"},
}

func writeSecurityTriageErr(w http.ResponseWriter, err error) {
	for _, row := range securityTriageErrRows {
		if errors.Is(err, row.err) {
			writeJSONStatus(w, row.status, map[string]string{"error": row.code, "detail": err.Error()})
			return
		}
	}
	writeErr(w, err)
}
