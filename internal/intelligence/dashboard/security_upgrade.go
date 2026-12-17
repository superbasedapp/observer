//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfixtask"
	"github.com/marmutapp/superbased-observer/internal/secupgrade"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_upgrade.go serves the finding drawer's "Try this upgrade"
// (security gap closure plan section 3 S7):
//
//	GET  /api/security/upgrade/plan?finding=<id>[&choice=<id>]
//	                                              the offer, the editable
//	                                              plan, the hosts and the
//	                                              notice; mints the confirm
//	POST /api/security/upgrade/lookup             for a package pulled in by
//	                                              others: read the registry
//	                                              in a sandbox for what to
//	                                              upgrade (lane S6)
//	POST /api/security/upgrade/run                one person-started trial
//	GET  /api/security/upgrade/trial?id=<id>      one trial's record
//	GET  /api/security/upgrade/trials             recent trials
//
// Owner-local. The server re-reads the finding and builds the trial's
// finding from its own rows; only the three editable commands and the
// agreement come from the request, and the choice (which version to try, or
// for a package pulled in by others what to change), which must be one the
// server offers. The run and the lookup
// are held for a person like every other launch (launch_hold.go) and asked
// by guard rule R-168; the run's agreement is R-165's to refuse an agent.

// securityUpgradeBodyMax caps the run body.
const securityUpgradeBodyMax = 16 << 10

// securityUpgradeShown is how many trials the list returns.
const securityUpgradeShown = 20

type securityUpgradePlanJS struct {
	dashapi.UpgradeTrialPlan
	ConfirmToken string             `json:"confirm_token"`
	FindingID    string             `json:"finding_id"`
	Finding      secupgrade.Finding `json:"finding"`
	ProjectRoot  string             `json:"project_root"`
	// Words are the five results, exactly as a trial reads.
	Words map[string]string `json:"words"`
	// Versions are the versions to pick from (none when there is only the
	// suggested one); VersionChoice is the one this plan holds.
	Versions      []secupgrade.VersionChoice `json:"versions,omitempty"`
	VersionChoice string                     `json:"version_choice,omitempty"`
}

type securityUpgradeRunRequest struct {
	Finding string `json:"finding"`
	// Choice is the offered choice for a package pulled in by others, or
	// secupgrade.ChoiceThisOnly for the smaller version.
	Choice  string `json:"choice"`
	Install string `json:"install"`
	Build   string `json:"build"`
	Test    string `json:"test"`
	Agree   bool   `json:"agree"`
	// Surface is "cli" from `observer security upgrade try`.
	Surface string `json:"surface"`
}

// securityUpgradeFinding re-reads an open dependency finding and returns the
// trial's view of it and its project root on this machine.
func (s *Server) securityUpgradeFinding(r *http.Request, id string) (secupgrade.Finding, string, int, error) {
	id = strings.TrimSpace(id)
	if id == "" || len(id) > 64 {
		return secupgrade.Finding{}, "", http.StatusBadRequest, errors.New("bad finding id")
	}
	ctx := r.Context()
	st := store.New(s.db())
	got, err := st.ListSecFindings(ctx, store.SecFindingFilter{ID: id, Limit: 1})
	if err != nil {
		return secupgrade.Finding{}, "", http.StatusInternalServerError, err
	}
	if len(got) == 0 {
		return secupgrade.Finding{}, "", http.StatusNotFound, errors.New("unknown finding")
	}
	f := got[0]
	if f.Category != policy.FindingVulnerableDependency {
		return secupgrade.Finding{}, "", http.StatusConflict, errors.New("Try this upgrade is for a vulnerable dependency finding")
	}
	if f.Status != policy.FindingStatusOpen {
		return secupgrade.Finding{}, "", http.StatusConflict, errors.New("the finding is not open")
	}
	index, err := securityProjectIndex(ctx, st)
	if err != nil {
		return secupgrade.Finding{}, "", http.StatusInternalServerError, err
	}
	ref, ok := index[f.Project.RootHash]
	if !ok || ref.Root == "" {
		return secupgrade.Finding{}, "", http.StatusConflict, errors.New("the finding's project is not known on this machine")
	}
	ev := s.securityDependencyEvidence(r, st, got)[f.ID]
	reads := s.securityDepReadsOf()
	reads.others = securityOtherPackageFindings(ctx, st, f, ev)
	dep := securityDependencyDetail(f, ev, ref.Root, reads)
	if dep == nil {
		return secupgrade.Finding{}, "", http.StatusConflict, errors.New("the finding's package could not be read")
	}
	out := secupgrade.Finding{
		Ecosystem: dep.Ecosystem, Name: dep.Name, Version: dep.Version, Suggested: dep.SuggestedVersion,
		Relationship: dep.Relationship, IntroducedBy: dep.IntroducedBy, RelPath: dep.Location.RelPath,
	}
	// Every known advisory's ranges, not only this finding's: an indirect
	// choice that leaves another advisory of the package open is refused
	// the same way (dep.ranges holds this finding's too).
	for _, r := range dep.ranges {
		out.Affected = append(out.Affected, secupgrade.Range{Introduced: r.Introduced, Fixed: r.Fixed, LastAffected: r.LastAffected})
	}
	if dep.ranges == nil {
		for _, a := range dep.Advisories {
			for _, r := range a.Ranges {
				out.Affected = append(out.Affected, secupgrade.Range{Introduced: r.Introduced, Fixed: r.Fixed, LastAffected: r.LastAffected})
			}
		}
	}
	if dep.PackageFix != nil {
		out.SuggestedWords, out.ThisOnly = dep.PackageFix.Words, dep.PackageFix.ThisOnly
	}
	return out, ref.Root, 0, nil
}

// handleSecurityUpgradePlan serves GET /api/security/upgrade/plan.
func (s *Server) handleSecurityUpgradePlan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.opts.UpgradeTrials == nil {
		http.NotFound(w, r)
		return
	}
	id := r.URL.Query().Get("finding")
	f, root, code, err := s.securityUpgradeFinding(r, id)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	picked := strings.TrimSpace(r.URL.Query().Get("choice"))
	versions := secupgrade.VersionChoices(f)
	f, choice := f.WithVersionChoice(picked)
	pl, err := s.opts.UpgradeTrials.Plan(r.Context(), root, f, choice)
	if err != nil {
		writeErrStatus(w, err, http.StatusInternalServerError)
		return
	}
	out := securityUpgradePlanJS{
		UpgradeTrialPlan: pl, ConfirmToken: setConfirmCookie(w, r), FindingID: id, Finding: f, ProjectRoot: root,
		Words: secupgrade.ResultWords,
	}
	if pl.Offered && pl.Indirect == nil {
		out.Versions = versions
		if choice != picked {
			out.VersionChoice = picked
		}
	}
	writeJSON(w, out)
}

// handleSecurityUpgradeLookup serves POST /api/security/upgrade/lookup: it
// waits for the lookup and answers the new plan.
func (s *Server) handleSecurityUpgradeLookup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireJSONConfirm(w, r) {
		return
	}
	if s.opts.UpgradeTrials == nil {
		http.NotFound(w, r)
		return
	}
	var body securityUpgradeRunRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securityUpgradeBodyMax)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	id := strings.TrimSpace(body.Finding)
	f, root, code, err := s.securityUpgradeFinding(r, id)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	pl, err := s.opts.UpgradeTrials.Lookup(r.Context(), root, f)
	if err != nil {
		http.Error(w, err.Error(), securityUpgradeStatus(err))
		return
	}
	writeJSON(w, securityUpgradePlanJS{
		UpgradeTrialPlan: pl, ConfirmToken: setConfirmCookie(w, r), FindingID: id, Finding: f, ProjectRoot: root,
		Words: secupgrade.ResultWords,
	})
}

// securityUpgradeStatus is a runner refusal's status.
func securityUpgradeStatus(err error) int {
	switch {
	case errors.Is(err, dashapi.ErrUpgradeTrialNotAgreed):
		return http.StatusBadRequest
	case errors.Is(err, dashapi.ErrUpgradeTrialBusy), errors.Is(err, dashapi.ErrUpgradeTrialNotOffered), errors.Is(err, dashapi.ErrUpgradeTrialNoChoice):
		return http.StatusConflict
	case errors.Is(err, dashapi.ErrUpgradeTrialUnavailable):
		return http.StatusServiceUnavailable
	}
	return http.StatusBadRequest
}

// handleSecurityUpgradeRun serves POST /api/security/upgrade/run.
func (s *Server) handleSecurityUpgradeRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireJSONConfirm(w, r) {
		return
	}
	if s.opts.UpgradeTrials == nil {
		http.NotFound(w, r)
		return
	}
	var body securityUpgradeRunRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securityUpgradeBodyMax)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	f, root, code, err := s.securityUpgradeFinding(r, body.Finding)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	surface := "dashboard"
	if body.Surface == "cli" {
		surface = "cli"
	}
	f, choice := f.WithVersionChoice(strings.TrimSpace(body.Choice))
	rec, err := s.opts.UpgradeTrials.StartRun(r.Context(), dashapi.UpgradeTrialRequest{
		FindingID: strings.TrimSpace(body.Finding), ProjectRoot: root, Finding: f,
		Install: body.Install, Build: body.Build, Test: body.Test, Agreed: body.Agree, Surface: surface,
		Choice: choice,
	})
	if err != nil {
		http.Error(w, err.Error(), securityUpgradeStatus(err))
		return
	}
	writeJSON(w, rec)
}

// handleSecurityUpgradeTrial serves GET /api/security/upgrade/trial.
func (s *Server) handleSecurityUpgradeTrial(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.opts.UpgradeTrials == nil {
		http.NotFound(w, r)
		return
	}
	rec, ok := s.opts.UpgradeTrials.Trial(r.URL.Query().Get("id"))
	if !ok {
		http.Error(w, "unknown trial", http.StatusNotFound)
		return
	}
	writeJSON(w, rec)
}

// handleSecurityUpgradeTrials serves GET /api/security/upgrade/trials
// (?finding=<id> keeps one finding's trials).
func (s *Server) handleSecurityUpgradeTrials(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.opts.UpgradeTrials == nil {
		http.NotFound(w, r)
		return
	}
	finding := r.URL.Query().Get("finding")
	out := []dashapi.UpgradeTrial{}
	for _, t := range s.opts.UpgradeTrials.Recent(0) {
		if finding != "" && t.FindingID != finding {
			continue
		}
		out = append(out, t)
		if len(out) >= securityUpgradeShown {
			break
		}
	}
	writeJSON(w, map[string]any{"trials": out})
}

// securityUpgradeBroke returns the failed trial a fix launch names, for
// that finding: only a finished trial whose upgrade broke a step, or whose
// version change itself failed, is handed to the agent.
func (s *Server) securityUpgradeBroke(trialID, findingID string) (dashapi.UpgradeTrial, error) {
	if s.opts.UpgradeTrials == nil {
		return dashapi.UpgradeTrial{}, errors.New("Try this upgrade is not available on this machine")
	}
	t, ok := s.opts.UpgradeTrials.Trial(trialID)
	if !ok {
		return dashapi.UpgradeTrial{}, errors.New("unknown upgrade trial")
	}
	if t.FindingID != findingID || t.State != "done" || !secupgrade.FixableFailure(t.Verdict) {
		return dashapi.UpgradeTrial{}, errors.New("that upgrade trial is not a finished trial of this finding that failed")
	}
	return t, nil
}

// securityFixUpgrade is the broken trial a fix plan or launch names (nil
// when it names none), for that finding only.
func (s *Server) securityFixUpgrade(trialID, findingID string) (*dashapi.UpgradeTrial, error) {
	if strings.TrimSpace(trialID) == "" {
		return nil, nil
	}
	t, err := s.securityUpgradeBroke(strings.TrimSpace(trialID), strings.TrimSpace(findingID))
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// securityFixWithUpgrade is a fix task's prompt with a broken trial's
// version change and failing output appended (the prompt unchanged when
// there is none). The plan shows, and the launch sends, the same text.
func securityFixWithUpgrade(prompt string, t *dashapi.UpgradeTrial) string {
	if t == nil {
		return prompt
	}
	pkg, from, to := t.Finding.Name, t.Finding.Version, t.Finding.Suggested
	if t.Choice != nil {
		pkg, from, to = t.Choice.Package, t.Choice.From, t.Choice.To
	}
	return secfixtask.AppendUpgradeFailure(prompt, secfixtask.UpgradeFailure{
		Package: pkg, From: from, To: to,
		Branch: t.Branch, Command: securityUpgradeFailedCommand(*t), Output: t.FailedOutput,
		ChangeFailed: t.Verdict.Code != secupgrade.ResultBroke,
	})
}

// securityUpgradeFailedCommand is the failing step's command: the change
// itself, or a step after it.
func securityUpgradeFailedCommand(t dashapi.UpgradeTrial) string {
	for i := len(t.Steps) - 1; i >= 0; i-- {
		if st := t.Steps[i]; (st.Phase == secupgrade.PhaseAfter || st.Phase == secupgrade.PhaseApply) && !st.Passed() {
			return st.Command
		}
	}
	return ""
}

// securityUpgradeHeld is the hold's card of a trial an agent asked for
// (heldExtras): no agent runs, so the card names the package, the version
// change, the project and the exact commands the confirm would run, in the
// server's words. A finding the route would refuse is refused here.
func (s *Server) securityUpgradeHeld(r *http.Request, body []byte) heldExtra {
	var b securityUpgradeRunRequest
	if err := json.Unmarshal(body, &b); err != nil {
		return heldExtra{Refuse: func(w http.ResponseWriter) { http.Error(w, "invalid JSON body", http.StatusBadRequest) }}
	}
	f, root, code, err := s.securityUpgradeFinding(r, b.Finding)
	if err != nil {
		return heldExtra{Refuse: func(w http.ResponseWriter) { http.Error(w, err.Error(), code) }}
	}
	f, choice := f.WithVersionChoice(strings.TrimSpace(b.Choice))
	change := f.Name + " " + f.Version + " to " + f.Suggested
	if choice != "" && s.opts.UpgradeTrials != nil {
		pl, err := s.opts.UpgradeTrials.Plan(r.Context(), root, f, choice)
		if err != nil || pl.Indirect == nil || pl.Indirect.Choice == "" {
			return heldExtra{Refuse: func(w http.ResponseWriter) {
				http.Error(w, "that choice is not offered for this finding", http.StatusConflict)
			}}
		}
		for _, c := range pl.Indirect.Choices {
			if c.ID == pl.Indirect.Choice {
				change = c.Label + " (" + c.Apply + ")"
			}
		}
	}
	rows := []dashapi.PendingLaunchDetail{
		{Label: "Change", Value: change},
		{Label: "Project", Value: root},
		{Label: "Install", Value: b.Install},
		{Label: "Build", Value: b.Build},
		{Label: "Test", Value: b.Test},
		{Label: "Runs", Value: "the project's own code and its packages' install scripts, in a box of its own on a sandbox copy of the project's committed work (each step starts a fresh box, and your working folder is not changed)", Warn: true},
	}
	return heldExtra{Card: &heldCard{What: "Try this upgrade of " + f.Name + " (no agent runs)", Details: rows}}
}

// securityUpgradeLookupHeld is the hold's card of a lookup an agent asked
// for: it reads the package registry in a sandbox (no agent runs, none of
// the project's code runs).
func (s *Server) securityUpgradeLookupHeld(r *http.Request, body []byte) heldExtra {
	var b securityUpgradeRunRequest
	if err := json.Unmarshal(body, &b); err != nil {
		return heldExtra{Refuse: func(w http.ResponseWriter) { http.Error(w, "invalid JSON body", http.StatusBadRequest) }}
	}
	f, root, code, err := s.securityUpgradeFinding(r, b.Finding)
	if err != nil {
		return heldExtra{Refuse: func(w http.ResponseWriter) { http.Error(w, err.Error(), code) }}
	}
	rows := []dashapi.PendingLaunchDetail{
		{Label: "Package", Value: f.Name + " " + f.Version + ", pulled in by others"},
		{Label: "Project", Value: root},
		{Label: "Sends", Value: "the names of the packages that bring it in, to their public registry, from a sandbox", Warn: true},
	}
	return heldExtra{Card: &heldCard{What: "Look up what to upgrade for " + f.Name + " (no agent runs)", Details: rows}}
}
