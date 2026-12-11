//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// What a local scan holds for the project is what a box import compares with: open and
// decided dependency and infrastructure findings, not fixed or gone ones, not another
// category, not another project, and only for a box run.
func TestSecurityAssessKnownIsWhatALocalScanHolds(t *testing.T) {
	s, root := newTestServer(t)
	st := store.New(s.db())
	hash := secposture.ProjectRootHash(root)
	put := func(key, rule, path string, line int, cat policy.FindingCategory, status policy.FindingStatus, project string) {
		t.Helper()
		if _, _, err := st.UpsertSecFinding(context.Background(), secfinding.Normalize(secfinding.Finding{
			LocalKey: key, Rule: secfinding.Rule{ID: rule}, Category: cat, Severity: policy.FindingSeverityHigh, Confidence: policy.FindingConfidenceHigh,
			Baseline: policy.FindingBaselineNew, Project: secfinding.Project{RootHash: project},
			Location: secfinding.Location{RelPath: path, StartLine: line}, Message: "m", Status: status,
		}), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	put("dep-open", "GHSA-1", "requirements.txt", 1, policy.FindingVulnerableDependency, policy.FindingStatusOpen, hash)
	put("dep-fp", "GHSA-2", "go.mod", 3, policy.FindingVulnerableDependency, policy.FindingStatusFalsePositive, hash)
	put("iac-open", "DS-0002", "Dockerfile", 4, policy.FindingIaC, policy.FindingStatusOpen, hash)
	put("dep-fixed", "GHSA-3", "go.mod", 5, policy.FindingVulnerableDependency, policy.FindingStatusFixedVerified, hash)
	put("iac-gone", "DS-0026", "Dockerfile", 6, policy.FindingIaC, policy.FindingStatusNotReproduced, hash)
	put("code", "python.eval", "app.py", 2, policy.FindingCodeVuln, policy.FindingStatusOpen, hash)
	put("other-project", "GHSA-9", "requirements.txt", 1, policy.FindingVulnerableDependency, policy.FindingStatusOpen, "another-project-hash")

	got := s.securityAssessKnown(context.Background(), secassesssvc.Run{Kind: string(secassess.BoxAssessment), ProjectRootHash: hash})
	have := map[secassess.BoxKnown]bool{}
	for _, k := range got {
		have[k] = true
	}
	want := []secassess.BoxKnown{
		{Step: secassess.BoxSCA, RuleID: "GHSA-1", Path: "requirements.txt"},
		{Step: secassess.BoxSCA, RuleID: "GHSA-2", Path: "go.mod"},
		{Step: secassess.BoxIaC, RuleID: "DS-0002", Path: "Dockerfile", Line: 4},
	}
	if len(got) != len(want) {
		t.Fatalf("known = %+v", got)
	}
	for _, k := range want {
		if !have[k] {
			t.Errorf("missing %+v in %+v", k, got)
		}
	}
	if k := s.securityAssessKnown(context.Background(), secassesssvc.Run{Kind: "pentest_local", ProjectRootHash: hash}); k != nil {
		t.Errorf("another kind compares nothing: %+v", k)
	}
	if k := s.securityAssessKnown(context.Background(), secassesssvc.Run{Kind: string(secassess.BoxAssessment)}); k != nil {
		t.Errorf("no project compares nothing: %+v", k)
	}
}
