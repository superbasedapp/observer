//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_assess_llmrt_cred.go is the one route that keeps and clears the
// credential of an LLM red team target (v1.49.2):
//
//	PUT    /api/security/assessments/llmrt-credential  {project, request, credential}  save or replace
//	DELETE /api/security/assessments/llmrt-credential  {project, request}               clear
//
// The slot a credential is kept under is worked out HERE, from the target the
// eligibility rules accepted (the same rules a plan and a launch walk), never
// from a field the client sends, so a credential can only be saved for an address
// the run may send to and is bound to that address's origin. The value goes from
// the request body into the keychain through the seam and nowhere else: it is not
// logged, not audited, not returned. The answer says "saved" or "cleared" and the
// kind word, and the plan afterwards reads the same kind word; the dashboard
// never has the value to show again. A write needs the confirm token like every
// local write.

// securityAssessLLMRTCredBodyMax bounds the body: a credential is at most 4 KiB
// of value, plus the request.
const securityAssessLLMRTCredBodyMax = 64 << 10

// securityAssessLLMRTCredRequest is the route's body.
type securityAssessLLMRTCredRequest struct {
	// Project is the project's root hash (the plan's), so the rules see the same
	// project facts a plan sees.
	Project string `json:"project"`
	// Request is the target the credential is for: the plan's request.
	Request secassess.LLMRTRequest `json:"request"`
	// Credential is the value to keep (PUT only).
	Credential *securityAssessLLMRTCredValue `json:"credential,omitempty"`
}

// securityAssessLLMRTCredValue is the credential in the body of a save.
type securityAssessLLMRTCredValue struct {
	Kind   string `json:"kind"`
	Header string `json:"header,omitempty"`
	User   string `json:"user,omitempty"`
	Secret string `json:"secret"`
}

// securityAssessLLMRTCredAnswer is the route's answer: a closed word and the
// kind word. It never carries a value, the slot or the address.
type securityAssessLLMRTCredAnswer struct {
	Result string `json:"result"`
	Kind   string `json:"kind,omitempty"`
}

// The refusal codes of the route.
const (
	codeLLMRTCredNotAllowed = "credential_not_allowed" //nolint:gosec // G101: a refusal code, not a credential.
	codeLLMRTCredNotSaved   = "credential_not_saved"   //nolint:gosec // G101: a refusal code, not a credential.
)

// handleSecurityAssessLLMRTCredential serves PUT and DELETE
// /api/security/assessments/llmrt-credential.
func (s *Server) handleSecurityAssessLLMRTCredential(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireJSONConfirm(w, r) {
		return
	}
	seam := s.llmrtSeam()
	if seam == nil || seam.SaveCredential == nil || seam.ClearCredential == nil {
		writeSecurityAssessRefusal(w, http.StatusServiceUnavailable, "", codeLLMRTUnavailable, llmrtUnavailableWords)
		return
	}
	var body securityAssessLLMRTCredRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securityAssessLLMRTCredBodyMax)).Decode(&body); err != nil {
		// The decoder's own text is left out: a body that carries a secret is not echoed.
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	index, err := securityProjectIndex(ctx, store.New(s.db()))
	if err != nil {
		writeErrStatus(w, err, http.StatusInternalServerError)
		return
	}
	ref, known := index[body.Project]
	if !known {
		http.Error(w, "unknown project", http.StatusNotFound)
		return
	}
	facts, _, ok := s.securityAssessLLMRTFacts(ctx, ref.Root)
	if !ok {
		writeSecurityAssessRefusal(w, http.StatusServiceUnavailable, "", codeLLMRTUnavailable, llmrtUnavailableWords)
		return
	}
	// The slot comes from the rules: a credential is kept only for a target that
	// takes one, at an address that passed the allow rule, in a plan that got as
	// far as the spend rule (so the kind is on and the lane is real).
	gate := secassess.LLMRTEligible(facts, body.Request, false)
	if !gate.Credential.Applies || !(gate.OK || llmrtRuleReached(gate.Rule, "L8")) {
		reason := "This target does not take a credential, or its address is not one a run may send to. Fix the target first."
		if !gate.OK && !llmrtRuleReached(gate.Rule, "L8") && gate.Reason != "" {
			reason = gate.Reason
		}
		writeSecurityAssessRefusal(w, http.StatusConflict, gate.Rule, codeLLMRTCredNotAllowed, reason)
		return
	}
	slot := gate.Credential.Slot
	if r.Method == http.MethodDelete {
		if err := seam.ClearCredential(slot); err != nil {
			http.Error(w, "The credential could not be removed from the keychain.", http.StatusInternalServerError)
			return
		}
		s.recordManageAudit(r, "llmrt_credential_clear", "")
		writeJSON(w, securityAssessLLMRTCredAnswer{Result: "cleared"})
		return
	}
	if body.Credential == nil {
		writeSecurityAssessRefusal(w, http.StatusBadRequest, "", codeLLMRTBadRequest, "Pick a kind and enter the credential to save.")
		return
	}
	cred := secassess.LLMRTCredential{
		Kind: body.Credential.Kind, Header: body.Credential.Header, User: body.Credential.User, Secret: body.Credential.Secret,
		Origin: secassess.LLMRTCredentialOrigin(gate.Target.Scheme, gate.Target.Host),
	}
	if code, why := secassess.LLMRTCredentialProblem(cred); code != "" {
		writeSecurityAssessRefusal(w, http.StatusBadRequest, "", code, why)
		return
	}
	if err := seam.SaveCredential(slot, dashapi.LLMRTCredential{Kind: cred.Kind, Header: cred.Header, User: cred.User, Secret: cred.Secret, Origin: cred.Origin}); err != nil {
		writeSecurityAssessRefusal(w, http.StatusInternalServerError, "", codeLLMRTCredNotSaved, "The credential could not be saved to the keychain. Nothing was kept.")
		return
	}
	s.recordManageAudit(r, "llmrt_credential_save", "kind="+cred.Kind)
	writeJSON(w, securityAssessLLMRTCredAnswer{Result: "saved", Kind: cred.Kind})
}
