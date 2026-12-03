package dashboard

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// Policy families (Settings > Organization), the dashboard twin of `observer
// org policy` (docs/policy-families.md). Both routes are owner-local: the
// status names this machine's config path, and the decide route writes
// config.toml through the same cmd function the CLI runs. The GET mints the
// confirm token the POST requires.

// policyFamiliesSettingsSection is the Settings section the control renders
// under; an organization's read-only or hidden pin on it refuses the write.
// It is a var only so a test can point the pin check at a pinnable section:
// "enrolment" is on the unhideable Settings floor today
// (nodegov.UnhideableSettingsSectionIDs), so an organization cannot pin it and
// the check is defence in depth for an accept. A decline never reaches it.
var policyFamiliesSettingsSection = "enrolment"

// handlePolicyFamilies serves GET /api/enrolment/policy-families.
func (s *Server) handlePolicyFamilies(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	if s.opts.PolicyFamilies == nil {
		http.Error(w, "policy families are not wired on this dashboard", http.StatusNotImplemented)
		return
	}
	tok := setConfirmCookie(w, r)
	st, err := s.opts.PolicyFamilies.Status(r.Context())
	if err != nil {
		writeErr(w, fmt.Errorf("policy families: %w", err))
		return
	}
	writeJSON(w, map[string]any{"confirm_token": tok, "status": st})
}

// handlePolicyFamiliesDecide serves POST /api/enrolment/policy-families/decide:
// accept or decline one family, or answer a team organization's one-time
// question for every published family. POST + JSON + the confirm token.
//
// An organization's pin on the Settings section refuses an ACCEPT only:
// withdrawing consent (any decline) is never pinnable. The service takes the
// config write lock itself (the one this server's other config writers hold,
// config.WriteLock, plus a cross-process lock beside its record), so this
// handler must not hold s.configWriteMu around it.
func (s *Server) handlePolicyFamiliesDecide(w http.ResponseWriter, r *http.Request) {
	if !requireConfirmToken(w, r) {
		return
	}
	if s.opts.PolicyFamilies == nil {
		http.Error(w, "policy families are not wired on this dashboard", http.StatusNotImplemented)
		return
	}
	var body dashapi.PolicyFamilyRequest
	if err := decodeJSONBody(r, &body); err != nil {
		http.Error(w, "decode policy family request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if body.Action != "decline" && s.policyFamiliesGovernanceRefused(w, r) {
		return
	}
	out, err := s.opts.PolicyFamilies.Decide(r.Context(), body)
	if err != nil {
		if errors.Is(err, dashapi.ErrPolicyFamilyRequest) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeErr(w, fmt.Errorf("policy families: %w", err))
		return
	}
	if out.Changed {
		s.notifyConfigSaved()
	}
	target := body.Family
	if body.Published {
		target = "published"
	}
	s.recordManageAudit(r, "policy_family_"+body.Action, fmt.Sprintf("family=%s enforce=%t remove_auto=%t changed=%t families=%s",
		target, body.Enforce, body.RemoveAutoAccepted, out.Changed, strings.Join(out.Families, ",")))
	writeJSON(w, out)
}

// policyFamiliesGovernanceRefused applies the Settings-section pin to an
// accept (the caller never asks it about a decline).
func (s *Server) policyFamiliesGovernanceRefused(w http.ResponseWriter, r *http.Request) bool {
	if s.opts.Governance == nil {
		return false
	}
	eff := s.opts.Governance(r.Context())
	if !eff.VisibilityActive() {
		return false
	}
	if eff.IsSettingsSectionHidden(policyFamiliesSettingsSection) || eff.IsSettingsSectionReadOnly(policyFamiliesSettingsSection) {
		writeGovernanceRefusal(w, http.StatusConflict, "governance_read_only", policyFamiliesSettingsSection, eff,
			"This setting is pinned by your organization and cannot be changed here.")
		return true
	}
	return false
}
