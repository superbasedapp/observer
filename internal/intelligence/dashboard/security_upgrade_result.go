//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secdepdetail"
	"github.com/marmutapp/superbased-observer/internal/secupgrade"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_upgrade_result.go serves what a person does with a finished
// "Try this upgrade" trial (result lane, 2026-12-15):
//
//	GET  /api/security/upgrade/result?id=<trial>     the ref, the folder,
//	                                                 the branches made, the
//	                                                 finding's status now,
//	                                                 what may be done; mints
//	                                                 the confirm
//	POST /api/security/upgrade/result/branch         a branch from the
//	                                                 returned commit, in the
//	                                                 person's git name
//	POST /api/security/upgrade/result/apply          the change into a clean
//	                                                 folder at the trial's
//	                                                 start commit, staged
//	POST /api/security/upgrade/result/forget         the trial's ref deleted
//	POST /api/security/upgrade/result/pull-request   push the branch and open
//	                                                 a pull request with gh,
//	                                                 in a dashboard terminal
//
// Owner-local. Every write takes the confirm token, runs hardened git only
// (never the project's code) and is refused to an agent by guard rule R-165
// like the trial's agreement. "Scan again" is the existing project scan
// route; the state read says whether the finding cleared.

// securityUpgradeResultBodyMax caps a result action's body.
const securityUpgradeResultBodyMax = 4 << 10

// securityUpgradePackageScan caps the open findings read to count a
// package's remaining findings.
const securityUpgradePackageScan = 500

type securityUpgradeResultJS struct {
	dashapi.UpgradeResultState
	ConfirmToken string `json:"confirm_token"`
	FindingID    string `json:"finding_id"`
	// ProjectRootHash is what "Scan again" scans.
	ProjectRootHash string `json:"project_root_hash,omitempty"`
	// FindingStatus is the finding's status now ("" when it is gone).
	FindingStatus string `json:"finding_status,omitempty"`
	// PackageOpen counts the open findings of the package, any version, in
	// the project; PackageWords say it.
	PackageOpen  int    `json:"package_open"`
	PackageWords string `json:"package_words,omitempty"`
	FindingWords string `json:"finding_words,omitempty"`
	// CanFix says the failure is handed to "Fix with an agent".
	CanFix bool `json:"can_fix"`
}

type securityUpgradeResultRequest struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Branch string `json:"branch"`
}

// securityUpgradeResults is the result seam, or nil on a build without it.
func (s *Server) securityUpgradeResults() dashapi.UpgradeTrialResults {
	if s.opts.UpgradeTrials == nil {
		return nil
	}
	res, _ := s.opts.UpgradeTrials.(dashapi.UpgradeTrialResults)
	return res
}

// securityUpgradeResultStatus maps a result error to its HTTP status.
func securityUpgradeResultStatus(err error) int {
	if errors.Is(err, dashapi.ErrUpgradeResultRefused) {
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

// securityUpgradeFindingNow is the finding's status now, its project, and
// how many findings of its package (any version) stay open there.
func (s *Server) securityUpgradeFindingNow(r *http.Request, t dashapi.UpgradeTrial) (status, rootHash string, open int) {
	ctx := r.Context()
	st := store.New(s.db())
	got, err := st.ListSecFindings(ctx, store.SecFindingFilter{ID: t.FindingID, Limit: 1})
	if err != nil || len(got) == 0 {
		return "", "", -1
	}
	status, rootHash = string(got[0].Status), got[0].Project.RootHash
	// The finding's own package, also when the trial changed the package
	// that pulls it in.
	name := t.Finding.Name
	all, err := st.ListSecFindings(ctx, store.SecFindingFilter{
		ProjectRootHash: rootHash, Status: policy.FindingStatusOpen,
		Categories: []string{string(policy.FindingVulnerableDependency)}, Limit: securityUpgradePackageScan,
	})
	if err != nil {
		return status, rootHash, -1
	}
	ev := s.securityDependencyEvidence(r, st, all)
	for _, f := range all {
		if p, ok := secdepdetail.ParsePackage(string(f.Category), ev[f.ID]); ok && p.Name == name && strings.EqualFold(p.Ecosystem, t.Finding.Ecosystem) {
			open++
		}
	}
	return status, rootHash, open
}

// securityUpgradeFindingWords say whether the finding cleared.
func securityUpgradeFindingWords(status string) string {
	switch policy.FindingStatus(status) {
	case "":
		return "The finding is no longer recorded."
	case policy.FindingStatusOpen:
		return "The last scan still finds this finding. After applying the upgrade, scan again."
	case policy.FindingStatusNotReproduced, policy.FindingStatusFixedVerified:
		return "The last scan no longer finds this finding."
	}
	return "The finding is closed (" + strings.ReplaceAll(status, "_", " ") + ")."
}

// securityUpgradePackageWords say how many findings of the package stay.
func securityUpgradePackageWords(name string, open int) string {
	switch {
	case open < 0:
		return ""
	case open == 0:
		return "No open finding for " + name + " remains in this project."
	case open == 1:
		return "1 open finding for " + name + " remains in this project."
	}
	return fmt.Sprintf("%d open findings for %s remain in this project.", open, name)
}

// handleSecurityUpgradeResult serves GET /api/security/upgrade/result.
func (s *Server) handleSecurityUpgradeResult(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	res := s.securityUpgradeResults()
	if res == nil {
		http.NotFound(w, r)
		return
	}
	id := r.URL.Query().Get("id")
	t, ok := s.opts.UpgradeTrials.Trial(id)
	if !ok {
		http.Error(w, "unknown trial", http.StatusNotFound)
		return
	}
	state, err := res.ResultState(r.Context(), id)
	if err != nil {
		writeErrStatus(w, err, securityUpgradeResultStatus(err))
		return
	}
	status, rootHash, open := s.securityUpgradeFindingNow(r, t)
	writeJSON(w, securityUpgradeResultJS{
		UpgradeResultState: state, ConfirmToken: setConfirmCookie(w, r), FindingID: t.FindingID,
		ProjectRootHash: rootHash, FindingStatus: status, FindingWords: securityUpgradeFindingWords(status),
		PackageOpen: open, PackageWords: securityUpgradePackageWords(t.Finding.Name, open),
		CanFix: secupgrade.FixableFailure(t.Verdict),
	})
}

// securityUpgradeResultBody reads a result action's body after the confirm.
func (s *Server) securityUpgradeResultBody(w http.ResponseWriter, r *http.Request) (dashapi.UpgradeTrialResults, securityUpgradeResultRequest, bool) {
	var body securityUpgradeResultRequest
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, body, false
	}
	if !requireJSONConfirm(w, r) {
		return nil, body, false
	}
	res := s.securityUpgradeResults()
	if res == nil {
		http.NotFound(w, r)
		return nil, body, false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securityUpgradeResultBodyMax)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return nil, body, false
	}
	body.ID = strings.TrimSpace(body.ID)
	if body.ID == "" {
		http.Error(w, "the trial id is required", http.StatusBadRequest)
		return nil, body, false
	}
	return res, body, true
}

// securityUpgradeResultDone answers one action.
func (s *Server) securityUpgradeResultDone(w http.ResponseWriter, what, id string, done dashapi.UpgradeResultDone, err error) {
	if err != nil {
		writeErrStatus(w, err, securityUpgradeResultStatus(err))
		return
	}
	if s.opts.Logger != nil {
		s.opts.Logger.Info("dashboard: upgrade trial result", slog.String("action", what), slog.String("trial", id))
	}
	writeJSON(w, done)
}

// handleSecurityUpgradeResultBranch serves POST .../result/branch.
func (s *Server) handleSecurityUpgradeResultBranch(w http.ResponseWriter, r *http.Request) {
	res, body, ok := s.securityUpgradeResultBody(w, r)
	if !ok {
		return
	}
	done, err := res.CreateBranch(r.Context(), body.ID, body.Name)
	s.securityUpgradeResultDone(w, "branch", body.ID, done, err)
}

// handleSecurityUpgradeResultApply serves POST .../result/apply.
func (s *Server) handleSecurityUpgradeResultApply(w http.ResponseWriter, r *http.Request) {
	res, body, ok := s.securityUpgradeResultBody(w, r)
	if !ok {
		return
	}
	done, err := res.ApplyToFolder(r.Context(), body.ID)
	s.securityUpgradeResultDone(w, "apply", body.ID, done, err)
}

// handleSecurityUpgradeResultForget serves POST .../result/forget.
func (s *Server) handleSecurityUpgradeResultForget(w http.ResponseWriter, r *http.Request) {
	res, body, ok := s.securityUpgradeResultBody(w, r)
	if !ok {
		return
	}
	done, err := res.Forget(r.Context(), body.ID)
	s.securityUpgradeResultDone(w, "forget", body.ID, done, err)
}

// handleSecurityUpgradeResultPR serves POST .../result/pull-request: the
// push and gh run in a dashboard terminal, where the person sees them and
// answers gh's questions.
func (s *Server) handleSecurityUpgradeResultPR(w http.ResponseWriter, r *http.Request) {
	res, body, ok := s.securityUpgradeResultBody(w, r)
	if !ok {
		return
	}
	if s.opts.LaunchManager == nil {
		writeTerminalUnavailable(w, "")
		return
	}
	argv, err := res.PullRequestArgv(r.Context(), body.ID, body.Branch)
	if err != nil {
		writeErrStatus(w, err, securityUpgradeResultStatus(err))
		return
	}
	label := "upgrade-pr:" + body.ID
	handle, err := s.opts.LaunchManager.CreateSetup(SetupSpec{Argv: argv, Label: label, Exclusive: true})
	if err != nil {
		writeSetupSpawnErr(w, err)
		return
	}
	if s.opts.Logger != nil {
		s.opts.Logger.Info("dashboard: upgrade trial pull request terminal", slog.String("trial", body.ID))
	}
	writeJSON(w, map[string]string{
		"handle": handle, "label": label,
		"words": "A terminal opened: it pushes the branch and runs gh pr create. Answer gh's questions there.",
	})
}
