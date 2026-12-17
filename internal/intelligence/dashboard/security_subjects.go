//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secsubject"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_subjects.go serves the findings about things that are not
// repositories (security gap closure plan, lanes T0 and C1): the
// Infrastructure security page's subjects (hosts today; cloud accounts and
// domains say they are not available yet) and its Hosts card. A subject's
// findings are listed by the existing findings routes with
// ?subject_kind=<kind>; the Code security page leaves the infrastructure
// kinds out (securityFindingsFilter).

// securitySubjectJS is one subject on GET /api/security/subjects.
type securitySubjectJS struct {
	RootHash string `json:"root_hash"`
	Kind     string `json:"kind"`
	Noun     string `json:"noun"`
	Label    string `json:"label"`
	// How is how the subject was reached ("ssh", "local", "folder", "path")
	// and Target the alias or folder, so a person can scan it again.
	How       string            `json:"how,omitempty"`
	Target    string            `json:"target,omitempty"`
	Open      int               `json:"open"`
	Counts    []securityCountJS `json:"counts"`
	LastRunAt string            `json:"last_run_at,omitempty"`
	Runs      []securityRunJS   `json:"runs"`
}

// securitySubjectsResponse is GET /api/security/subjects.
type securitySubjectsResponse struct {
	Kinds    []secsubject.KindInfo `json:"kinds"`
	Subjects []securitySubjectJS   `json:"subjects"`
}

// securitySubjectIndex maps a root hash to its subject row.
func securitySubjectIndex(ctx context.Context, st *store.Store) (map[string]store.SecSubject, error) {
	subs, err := st.SecSubjects(ctx, nil)
	if err != nil {
		return nil, err
	}
	out := make(map[string]store.SecSubject, len(subs))
	for _, s := range subs {
		out[s.RootHash] = s
	}
	return out, nil
}

// securitySubjectNoun is a stored kind in words.
func securitySubjectNoun(kind string) string {
	if info, ok := secsubject.Info(secsubject.Kind(kind)); ok {
		return info.Noun
	}
	return kind
}

// securitySubjectHow names how a subject was reached from its settings.
func securitySubjectHow(settings map[string]string) (how, target string) {
	for _, k := range []string{"ssh", "folder", "path"} {
		if v := settings[k]; v != "" {
			return k, v
		}
	}
	if settings["local"] != "" {
		return "local", ""
	}
	return "", ""
}

// handleSecuritySubjects serves GET /api/security/subjects
// (?page=infrastructure, the default, or code; ?kind=<kind> narrows): the
// kinds table and every subject of the page's kinds, each with its open
// finding counts and its newest run per driver.
func (s *Server) handleSecuritySubjects(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	page := r.URL.Query().Get("page")
	if page == "" {
		page = secsubject.PageInfrastructure
	}
	kinds := secsubject.Strings(secsubject.OnPage(page))
	if k := r.URL.Query().Get("kind"); k != "" {
		kinds = []string{k}
	}
	resp := securitySubjectsResponse{Kinds: secsubject.Kinds(), Subjects: []securitySubjectJS{}}
	if len(kinds) == 0 {
		writeJSON(w, resp)
		return
	}
	st := store.New(s.db())
	subs, err := st.SecSubjects(ctx, kinds)
	if err != nil {
		http.Error(w, "load subjects: "+err.Error(), http.StatusInternalServerError)
		return
	}
	runs, err := st.SecLatestDriverRuns(ctx, "")
	if err != nil {
		http.Error(w, "load scan runs: "+err.Error(), http.StatusInternalServerError)
		return
	}
	runsBy := map[string][]store.SecDriverRun{}
	for _, run := range runs {
		runsBy[run.ProjectRootHash] = append(runsBy[run.ProjectRootHash], run)
	}
	for _, sub := range subs {
		row := securitySubjectJS{
			RootHash: sub.RootHash, Kind: sub.Kind, Noun: securitySubjectNoun(sub.Kind), Label: sub.Label,
			Counts: []securityCountJS{}, Runs: []securityRunJS{},
		}
		row.How, row.Target = securitySubjectHow(sub.Settings)
		if !sub.LastRunAt.IsZero() {
			row.LastRunAt = sub.LastRunAt.UTC().Format(time.RFC3339)
		}
		counts, err := st.SecOpenCounts(ctx, sub.RootHash)
		if err != nil {
			http.Error(w, "load counts: "+err.Error(), http.StatusInternalServerError)
			return
		}
		for _, c := range counts {
			row.Counts = append(row.Counts, securityCountJS{Category: string(c.Category), Severity: string(c.Severity), N: c.N})
			row.Open += c.N
		}
		for _, run := range runsBy[sub.RootHash] {
			row.Runs = append(row.Runs, securityRunJS{
				Driver: run.Driver, Scope: run.Scope, Outcome: run.Outcome, Reason: run.Reason, Findings: run.Findings,
				StartedAt: run.StartedAt.UTC().Format(time.RFC3339), DurationMS: run.Duration.Milliseconds(),
			})
		}
		resp.Subjects = append(resp.Subjects, row)
	}
	writeJSON(w, resp)
}

// securityHostsBodyMax bounds a POST body.
const securityHostsBodyMax = 8 << 10

// handleSecurityHosts serves GET /api/security/hosts: the Hosts card's
// state (selected, the releases a host can be matched against, the folder
// command).
func (s *Server) handleSecurityHosts(w http.ResponseWriter, r *http.Request) {
	seam := s.opts.SecurityHosts
	if seam == nil || seam.State == nil {
		writeCompiledOut(w, "security.scan.host")
		return
	}
	writeJSON(w, seam.State(r.Context()))
}

// securityHostErrRows map the seam's refusals to their status, walked
// top-down; anything else is a 500.
var securityHostErrRows = []struct {
	err    error
	status int
	code   string
}{
	{dashapi.ErrHostNotSelected, http.StatusNotFound, "not_selected"},
	{dashapi.ErrHostBadTarget, http.StatusBadRequest, "bad_target"},
	{dashapi.ErrHostBusy, http.StatusConflict, "busy"},
}

// handleSecurityHostScan serves POST /api/security/hosts/scan: one host
// scan a person started on the card (this machine, a server over the
// person's own ssh, or a folder of collected files). It needs the confirm
// token like every security write, and guard rule R-165 keeps an agent
// from sending it.
func (s *Server) handleSecurityHostScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireConfirmToken(w, r) {
		return
	}
	seam := s.opts.SecurityHosts
	if seam == nil || seam.Scan == nil {
		writeCompiledOut(w, "security.scan.host")
		return
	}
	var req dashapi.HostScanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securityHostsBodyMax)).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad_body", "detail": err.Error()})
		return
	}
	res, err := seam.Scan(r.Context(), req)
	if err != nil {
		for _, row := range securityHostErrRows {
			if errors.Is(err, row.err) {
				writeJSONStatus(w, row.status, map[string]string{"error": row.code, "detail": err.Error()})
				return
			}
		}
		writeErr(w, err)
		return
	}
	writeJSON(w, res)
}
