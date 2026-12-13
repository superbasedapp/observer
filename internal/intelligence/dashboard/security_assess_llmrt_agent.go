//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// The agent-driven mode of the LLM red team (v1.49.2): the two places the generic
// agent-assessment route learns about an app lane. The kind (secassess.
// LLMRedTeamAgent) is an ordinary sandboxed agent kind, so its plan and its
// launch are the penetration test's: this file adds only the judgement of the
// target, which is the LLM red team's own (rules L1 to L13 through
// secassess.LLMRTAgentCheck) plus "an agent never holds a key and reaches only
// the app lane". Everything the dialog sends about the app (the lane, the
// service, the model, the request format) rides in the "llmrt" member of the
// request, exactly as the fixed set's launch does.

// codeEndpointHelper is the refusal of a launch of an agent kind that attacks an
// app lane while the request helper is off: the helper's log is the record of
// every attempt, so a run without it records nothing Observer can check.
const codeEndpointHelper = "endpoint_helper"

const reasonEndpointHelper = "The agent-driven red team records every attempt through the request helper, which is off or was left out because python3 was not found, so nothing was started. Turn on \"" + secassess.LabelProbeHelper + "\" in " + secassess.WhereSettings + ", and install python3 on this machine if it was left out."

// securityAssessEndpointPlan judges the target of an agent kind's plan from the
// query's llmrt fields. A refusal is the plan's answer and is written here (ok
// false); otherwise the lane's address becomes the plan's typed target and the
// app behind it is returned for the task. The plan's llmrt block carries only
// what the dialog needs of it: the one-line target the typed confirmation reads.
func (s *Server) securityAssessEndpointPlan(w http.ResponseWriter, r *http.Request, out *securityAssessPlanJS, src *securityAssessPlanSource, root string) (*secassess.LLMRTAgentApp, bool) {
	req := securityAssessLLMRTRequestFromQuery(r.URL.Query())
	echo := req
	echo.KeyEnv = "" // an agent takes no key; nothing typed there is echoed
	block := &securityAssessLLMRTPlanJS{
		Targets: []securityAssessLLMRTTargetJS{}, Lanes: []securityAssessLLMRTLaneJS{}, Measures: []string{}, StopWords: []string{}, Request: echo,
	}
	out.LLMRT = block
	out.TargetTyped = req.Target != ""
	facts, _, ok := s.securityAssessLLMRTFacts(r.Context(), root)
	if !ok {
		out.OK, out.Code, out.Reason = false, codeLLMRTUnavailable, llmrtUnavailableWords
		writeJSON(w, out)
		return nil, false
	}
	block.Available, block.Enabled = true, facts.Enabled
	v := secassess.LLMRTAgentCheck(facts, req, "", false)
	block.Normalized = v.Normalized
	if !v.OK {
		out.OK, out.Rule, out.Code, out.Reason = false, v.Rule, v.Code, v.Reason
		writeJSON(w, out)
		return nil, false
	}
	src.typed = v.Target
	return &v.App, true
}

// securityAssessEndpointLaunch judges the target of an agent kind's launch before
// the eligibility rules read it: the request's llmrt member passes the same
// rules, with the typed confirmation, and the launch must name exactly the lane
// address they worked out. It keeps the app for the task and answers a refusal
// itself (false).
func (s *Server) securityAssessEndpointLaunch(ctx context.Context, w http.ResponseWriter, l *securityAssessLaunch) bool {
	if l.body.LLMRT == nil {
		writeSecurityAssessRefusal(w, http.StatusBadRequest, "", codeLLMRTBadRequest, "The launch names no target: fill in the plan and read it again.")
		return false
	}
	facts, _, ok := s.securityAssessLLMRTFacts(ctx, l.ref.Root)
	if !ok {
		writeSecurityAssessRefusal(w, http.StatusServiceUnavailable, "", codeLLMRTUnavailable, llmrtUnavailableWords)
		return false
	}
	v := secassess.LLMRTAgentCheck(facts, *l.body.LLMRT, l.body.Target, true)
	if !v.OK {
		writeSecurityAssessRefusal(w, http.StatusConflict, v.Rule, v.Code, v.Reason)
		return false
	}
	l.app = &v.App
	return true
}

// securityAssessEndpointRun says a recorded run attacked an app lane, whose
// requests cannot be replayed against a fresh copy of the app a retest starts.
func securityAssessEndpointRun(r secassesssvc.Run) bool {
	k, ok := secassess.KindByID(r.Kind)
	return ok && k.Endpoint
}
