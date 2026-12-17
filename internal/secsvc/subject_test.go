//go:build !sbo_omit_security

package secsvc

import (
	"context"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secsubject"
	"github.com/marmutapp/superbased-observer/internal/store"
)

func hostFinding(key string) secfinding.Finding {
	return secfinding.Finding{
		LocalKey: key, Rule: secfinding.Rule{ID: "OSV-" + key}, Category: policy.FindingVulnerableDependency,
		Severity: policy.FindingSeverityHigh, Confidence: policy.FindingConfidenceHigh,
		Engine: secfinding.Engine{Driver: "security.scan.host"}, Status: policy.FindingStatusOpen,
	}
}

func hostRun(cov secscan.Coverage, keys ...string) secscan.Result {
	res := secscan.Result{Coverage: cov, Engine: secscan.EngineIdentity{Name: "security.scan.host"}}
	for _, k := range keys {
		res.Findings = append(res.Findings, hostFinding(k))
	}
	return res
}

func openKeys(t *testing.T, st *store.Store, rootHash string) map[string]bool {
	t.Helper()
	got, err := st.ListSecFindings(context.Background(), store.SecFindingFilter{
		ProjectRootHash: rootHash, Status: policy.FindingStatusOpen, Limit: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, f := range got {
		out[f.LocalKey] = true
	}
	return out
}

// TestSubjectRunAppearsByName: a scanned subject is listed by its name,
// with its findings under its own key, never a repository's.
func TestSubjectRunAppearsByName(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := realStore(t)
	sub := secsubject.Subject{Kind: secsubject.KindHost, ID: "m-1", Label: "build-server", Settings: map[string]string{"ssh": "build"}}
	t0 := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	run, err := RecordSubjectRun(ctx, st, sub, hostRun(secscan.Coverage{Outcome: secscan.OutcomeFindings}, "a"), t0, time.Second, nil, PartOf{})
	if err != nil {
		t.Fatal(err)
	}
	if run.New != 1 || !run.Complete {
		t.Fatalf("run = %+v", run)
	}
	subs, err := st.SecSubjects(ctx, []string{"host"})
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 1 || subs[0].Label != "build-server" || subs[0].RootHash != run.RootHash || subs[0].Settings["ssh"] != "build" {
		t.Fatalf("subjects = %+v", subs)
	}
	if !openKeys(t, st, run.RootHash)["a"] {
		t.Fatal("finding not stored under the subject")
	}
	// The Code security page leaves infrastructure findings out.
	code, err := st.ListSecFindings(ctx, store.SecFindingFilter{ExcludeSubjectKinds: []string{"host"}, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 0 {
		t.Fatalf("host finding listed with code findings: %d", len(code))
	}
	infra, err := st.ListSecFindings(ctx, store.SecFindingFilter{SubjectKinds: []string{"host"}, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(infra) != 1 {
		t.Fatalf("host findings = %d, want 1", len(infra))
	}
}

// TestSubjectPartialRunClosesNothing: a partial run (a not-scanned part or
// a truncated run) closes no older finding; the next complete run does.
func TestSubjectPartialRunClosesNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := realStore(t)
	sub := secsubject.Subject{Kind: secsubject.KindHost, ID: "m-2", Label: "web-1"}
	t0 := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	run, err := RecordSubjectRun(ctx, st, sub, hostRun(secscan.Coverage{Outcome: secscan.OutcomeFindings}, "a", "b"), t0, time.Second, nil, PartOf{})
	if err != nil {
		t.Fatal(err)
	}
	partials := []secscan.Coverage{
		{Outcome: secscan.OutcomeFindings, Skipped: []secscan.Skip{{Reason: "other_release"}}},
		{Outcome: secscan.OutcomeFindings, Truncated: true},
		{Outcome: secscan.OutcomeUnknown, Reason: "release_not_supported"},
	}
	for i, cov := range partials {
		r, err := RecordSubjectRun(ctx, st, sub, hostRun(cov, "a"), t0.Add(time.Duration(i+1)*time.Hour), time.Second, nil, PartOf{})
		if err != nil {
			t.Fatal(err)
		}
		if r.Closed != 0 || r.Complete {
			t.Fatalf("partial run %d closed %d (complete %v)", i, r.Closed, r.Complete)
		}
		if open := openKeys(t, st, run.RootHash); !open["a"] || !open["b"] {
			t.Fatalf("partial run %d closed a finding: %v", i, open)
		}
	}
	r, err := RecordSubjectRun(ctx, st, sub, hostRun(secscan.Coverage{Outcome: secscan.OutcomeFindings}, "a"), t0.Add(5*time.Hour), time.Second, nil, PartOf{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Closed != 1 {
		t.Fatalf("complete run closed %d, want 1", r.Closed)
	}
	if open := openKeys(t, st, run.RootHash); !open["a"] || open["b"] {
		t.Fatalf("after the complete run: %v", open)
	}
}
