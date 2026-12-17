//go:build !sbo_omit_security

package dashboard

import (
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// The technique view of a stored run (lane A4): which of the listed MITRE
// ATT&CK or MITRE ATLAS techniques the run tried, and what it found for each.
// The model answer and both exports read the one builder below, so the page,
// the Markdown and the JSON say the same thing. The statuses are decided by
// secassess.TechniqueStatuses (pure); this file only gathers its inputs.

// securityAssessStandards builds the technique view of a run from its checked
// result and the stored copy of the request-log records the model cites. It
// returns nil for a kind that has no technique list.
func (s *Server) securityAssessStandards(side *secassesssvc.SideData, run secassesssvc.Run, res secassess.Result) *secassess.StandardsView {
	var probes []secassess.ProbeRecord
	if stored, ok := secassesssvc.ReadProbes(side, run.ID); ok {
		probes = stored.Probes
	}
	return secassess.TechniqueStatuses(secassess.TechniqueInput{
		Kind: secassess.ID(run.Kind), Result: res, Edition: run.LLMEdition(), Probes: probes,
		ReplayWorked: s.securityAssessReplayWorked(run),
	})
}

// securityAssessReplayWorked is the feed of the clean-box replay (lane A2): the
// function it returns says whether Observer replayed a finding of the run in a
// clean box and the replay reproduced it, its indicator holding on the attack and
// not on the control, with the replay's own record intact. A finding that was
// never replayed, whose latest replay was not done (it could not be) or did not
// reproduce it reads false, and a run with no replay at all returns nil, which
// reads as "no finding has been replayed", so every finding is shown as claimed
// and no technique reads "worked" on an agent's word. It records a fact and
// closes nothing.
func (s *Server) securityAssessReplayWorked(run secassesssvc.Run) func(findingID string) bool {
	if run.Contract != string(secassess.ContractPentest) {
		return nil
	}
	side := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)).Side()
	worked := secassesssvc.ReplayWorked(secassesssvc.ReadReplays(side, run.ID))
	if len(worked) == 0 {
		return nil
	}
	return func(findingID string) bool { return worked[findingID] }
}
