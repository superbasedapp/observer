package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/availcompose"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// assistant_host_reports (cloud 0162; staff model and harness control):
// the worker writes each host's newest verified report and its probe of
// the staged pair; staff read them; no other role holds anything. Skipped
// loudly without SBCI_TEST_PG_DSN.

func hostReport(model string) pc.AssistantReport {
	return pc.AssistantReport{
		EnvelopeVersion: 4, ConfigEnabled: true, InForceUsable: true,
		InForce:   pc.AssistantChoice{Enabled: true, Provider: "anthropic", Model: model, Effort: "high", Harness: "pi"},
		Providers: []pc.AssistantProviderStatus{{ID: "anthropic", Kind: "anthropic", Usable: true}, {ID: "groq", Kind: "openai_compatible", Reason: pc.ReasonNoKey}},
		Harnesses: []pc.AssistantHarnessStatus{{ID: "pi", Usable: true}},
	}
}

func TestAssistantHostReportsGrantsAndRLS(t *testing.T) {
	t.Parallel()
	_, pool := newStore(t)
	ctx := context.Background()
	var rls, force bool
	if err := pool.QueryRow(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = 'assistant_host_reports'::regclass`).Scan(&rls, &force); err != nil {
		t.Fatal(err)
	}
	if !rls || !force {
		t.Errorf("row-level security enabled %v forced %v, want both", rls, force)
	}
	// The worker deletes the report of a host removed from its directory.
	grants := map[string][]string{"sbci_staff": {"SELECT"}, "sbci_worker": {"SELECT", "INSERT", "UPDATE", "DELETE"}}
	for _, role := range []string{"sbci_api", "sbci_worker", "sbci_aggregator", "sbci_app", "sbci_staff"} {
		for _, p := range []string{"SELECT", "INSERT", "UPDATE", "DELETE"} {
			want := false
			for _, g := range grants[role] {
				want = want || g == p
			}
			if got := tableLevelPriv(t, pool, role, "assistant_host_reports", p); got != want {
				t.Errorf("%s %s = %v, want %v", role, p, got, want)
			}
		}
	}
}

func TestAssistantHostReportsRoundTrip(t *testing.T) {
	t.Parallel()
	s, pool := newStore(t)
	w := newWorkerStore(t, pool)
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	digest := strings.Repeat("ab", 32)

	// Nothing staged yet.
	if _, _, ok, err := w.StagedAssistantPair(ctx); err != nil || ok {
		t.Fatalf("staged before any input: %v %v", ok, err)
	}
	if err := w.RecordAssistantHostReport(ctx, store.AssistantHostReport{HostID: "host-1", Report: hostReport("claude-haiku-5-5"), Digest: digest, ReportedAt: now}); err != nil {
		t.Fatal(err)
	}
	// An older report never replaces a newer one.
	if err := w.RecordAssistantHostReport(ctx, store.AssistantHostReport{HostID: "host-1", Report: hostReport("older-model"), Digest: digest, ReportedAt: now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// A report that breaks its contract, or a bad host id or digest, is refused.
	bad := hostReport("m")
	bad.InForceReason = pc.ReasonNoKey
	for _, r := range []store.AssistantHostReport{
		{HostID: "host-1", Report: bad, Digest: digest, ReportedAt: now},
		{HostID: "bad host", Report: hostReport("m"), Digest: digest, ReportedAt: now},
		{HostID: "host-1", Report: hostReport("m"), Digest: "nope", ReportedAt: now},
	} {
		if err := w.RecordAssistantHostReport(ctx, r); !errors.Is(err, store.ErrIssueInvalid) {
			t.Errorf("bad report %+v: %v", r.HostID, err)
		}
	}
	// Staff stage a provider and model; the worker reads the pair.
	now2 := now.Add(time.Minute)
	staffID, _ := registerTestStaff(t, s, staffauth.RoleOps, 71, now2)
	in, err := staffauth.ValidateAvailabilityInput(availcompose.SectionAssistant, availcompose.PlatformKey, []byte(`{"provider":"anthropic","model":"claude-haiku-5-5"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetAvailabilityInput(ctx, staffID, in, "try the default pair", now2, availcompose.Options{}); err != nil {
		t.Fatal(err)
	}
	provider, model, ok, err := w.StagedAssistantPair(ctx)
	if err != nil || !ok || provider != "anthropic" || model != "claude-haiku-5-5" {
		t.Fatalf("staged %q %q %v %v", provider, model, ok, err)
	}
	if err := w.RecordAssistantHostProbe(ctx, "host-1", pc.AssistantProbeResponse{Provider: provider, Model: model, Reason: pc.ReasonNoKey}, now2); err != nil {
		t.Fatal(err)
	}
	got, err := s.StaffAssistantHostReports(ctx)
	if err != nil || len(got) != 1 {
		t.Fatalf("staff read %+v: %v", got, err)
	}
	r := got[0]
	if r.HostID != "host-1" || r.Report.InForce.Model != "claude-haiku-5-5" || r.Digest != digest || !r.ReportedAt.Equal(now) {
		t.Fatalf("report %+v", r)
	}
	if r.Probe == nil || r.Probe.Provider != "anthropic" || r.Probe.Served || r.Probe.Reason != pc.ReasonNoKey || !r.Probe.At.Equal(now2) {
		t.Fatalf("probe %+v", r.Probe)
	}
	// A staged model alone is still staged (review item 6): the provider is
	// "", which each host fills with its in-force one.
	now3 := now2.Add(time.Minute)
	in, err = staffauth.ValidateAvailabilityInput(availcompose.SectionAssistant, availcompose.PlatformKey, []byte(`{"model":"claude-haiku-5-5"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetAvailabilityInput(ctx, staffID, in, "model only", now3, availcompose.Options{}); err != nil {
		t.Fatal(err)
	}
	if provider, model, ok, err := w.StagedAssistantPair(ctx); err != nil || !ok || provider != "" || model != "claude-haiku-5-5" {
		t.Fatalf("staged model only %q %q %v %v", provider, model, ok, err)
	}
	// Fix-verification 3: the worker forgets the report of a host no
	// longer in its directory, and only that one.
	if err := w.RecordAssistantHostReport(ctx, store.AssistantHostReport{HostID: "host-2", Report: hostReport("m"), Digest: digest, ReportedAt: now}); err != nil {
		t.Fatal(err)
	}
	// Round-3 review 4a: a report refreshed since the fence (by another
	// worker, whose directory still lists the host) is never forgotten.
	if n, err := w.ForgetAssistantHosts(ctx, []string{"host-2"}, now); err != nil || n != 0 {
		t.Fatalf("a report refreshed at the fence was forgotten: %d %v", n, err)
	}
	if n, err := w.ForgetAssistantHosts(ctx, []string{"host-2"}, time.Time{}); err != nil || n != 0 {
		t.Fatalf("a zero fence must forget nothing: %d %v", n, err)
	}
	if n, err := w.ForgetAssistantHosts(ctx, []string{"host-2"}, now.Add(time.Second)); err != nil || n != 1 {
		t.Fatalf("forget: %d %v", n, err)
	}
	if got, err := s.StaffAssistantHostReports(ctx); err != nil || len(got) != 1 || got[0].HostID != "host-2" {
		t.Fatalf("after forget %+v: %v", got, err)
	}
	if n, err := w.ForgetAssistantHosts(ctx, nil, now.Add(time.Hour)); err != nil || n != 0 {
		t.Fatalf("an empty directory must forget nothing (a misread list is not a removal): %d %v", n, err)
	}
}
