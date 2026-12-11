//go:build !sbo_omit_security

package dashboard

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_assess_box_known.go reads what a scan on this machine already holds for a
// box run's project, so the import of the run's dependency and infrastructure findings
// does not add a finding twice (secassess.BoxDropKnown does the comparison; this is
// only the read).

// securityAssessKnownMax is the most findings of a project read to find the ones a local
// scan already holds (five pages of the store's largest page); a project with more leaves
// the rest out of the comparison, so at worst a finding is imported twice, never dropped.
const securityAssessKnownMax = 5000

// securityAssessKnown reads the dependency and infrastructure findings a scan on this
// machine already holds for a box run's project: those a developer decided on (suppressed,
// accepted or marked false positive) and those still open, so an import does not bring
// back what was dealt with. A fixed or no-longer-seen finding is not held: the box seeing
// it again is news. Findings a SARIF import made carry no dependency or infrastructure
// category, so an earlier import of the same run never counts. Other kinds get none.
func (s *Server) securityAssessKnown(ctx context.Context, run secassesssvc.Run) []secassess.BoxKnown {
	if secassess.ID(run.Kind) != secassess.BoxAssessment || run.ProjectRootHash == "" {
		return nil
	}
	st := store.New(s.db())
	var out []secassess.BoxKnown
	for off := 0; off < securityAssessKnownMax; off += 1000 {
		page, err := st.ListSecFindings(ctx, store.SecFindingFilter{
			ProjectRootHash: run.ProjectRootHash, Categories: []string{string(policy.FindingVulnerableDependency), string(policy.FindingIaC)},
			Limit: 1000, Offset: off,
		})
		if err != nil {
			// Without the comparison the import adds the findings; it never drops one.
			return nil
		}
		for _, f := range page {
			if f.Status == policy.FindingStatusFixedVerified || f.Status == policy.FindingStatusNotReproduced {
				continue
			}
			k := secassess.BoxKnown{RuleID: f.Rule.ID, Path: f.Location.RelPath, Line: f.Location.StartLine, Step: secassess.BoxIaC}
			if f.Category == policy.FindingVulnerableDependency {
				k.Step, k.Line = secassess.BoxSCA, 0
			}
			out = append(out, k)
		}
		if len(page) < 1000 {
			break
		}
	}
	return out
}
