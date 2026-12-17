package orgclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// newGapTestClient is a managed node whose collector counts its runs, against
// a server that answers the integrity route with status (200 acknowledges).
func newGapTestClient(t *testing.T, status *atomic.Int32) (*Client, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	ctx := context.Background()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/managed-integrity" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		hits.Add(1)
		if code := int(status.Load()); code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		writeTestJSON(w, http.StatusOK, orgcontract.ManagedIntegrityResponse{Acknowledged: true})
	}))
	t.Cleanup(srv.Close)
	s := newAgentStore(t)
	if err := s.WriteEnrolment(ctx, store.Enrolment{
		OrgID: "org-1", OrgName: "Acme", OrgServerURL: srv.URL, UserID: "scim-42", UserEmail: "dev@acme.example",
		EnrolledAt: time.Now().UTC().Format(time.RFC3339), BearerKeyID: "test", Tenancy: orgcontract.TenancyManaged,
	}); err != nil {
		t.Fatal(err)
	}
	c := newTestClient(t, s, &memBearerStore{bearer: "bearer-xyz"})
	var collected atomic.Int32
	c.SetIntegrityCollector(func() orgcontract.ManagedIntegrityReport {
		collected.Add(1)
		return orgcontract.ManagedIntegrityReport{CaptureCheckVersion: orgcontract.ManagedCaptureCheckVersion}
	})
	return c, &collected, &hits
}

// TestPushCycleIntegrityReportFollowsTheHeartbeat pins the cadence: with the
// gap set to the heartbeat, the push cycle reports on its first cycle and
// then only when no report (from either cadence) ran within the gap, while
// the heartbeat's own report always runs. Without the gap the push cycle ran
// the probe on every cycle.
func TestPushCycleIntegrityReportFollowsTheHeartbeat(t *testing.T) {
	ctx := context.Background()
	var status atomic.Int32
	status.Store(http.StatusOK)
	c, collected, _ := newGapTestClient(t, &status)
	c.SetIntegrityCycleGap(5 * time.Minute)

	steps := []struct {
		name      string
		heartbeat bool
		age       time.Duration // set the last report this far back first; 0 leaves it
		want      int32
	}{
		{"first push cycle reports", false, 0, 1},
		{"next push cycle is inside the gap", false, 0, 1},
		{"heartbeat always reports", true, 0, 2},
		{"push cycle after the heartbeat is inside the gap", false, 0, 2},
		{"push cycle after the gap reports", false, 5*time.Minute + time.Second, 3},
	}
	for _, st := range steps {
		if st.age > 0 {
			c.integrityMu.Lock()
			c.lastIntegrityAt = time.Now().Add(-st.age)
			c.integrityMu.Unlock()
		}
		if st.heartbeat {
			c.ReportManagedIntegrity(ctx)
		} else {
			c.reportManagedIntegrityInCycle(ctx)
		}
		if got := collected.Load(); got != st.want {
			t.Fatalf("%s: collector ran %d times, want %d", st.name, got, st.want)
		}
	}
}

// TestPushCycleIntegrityReportWithoutGapReportsEveryCycle pins the default:
// no gap set (a client the daemon did not wire to a heartbeat) keeps the old
// behaviour, one report per push cycle.
func TestPushCycleIntegrityReportWithoutGapReportsEveryCycle(t *testing.T) {
	ctx := context.Background()
	var status atomic.Int32
	status.Store(http.StatusOK)
	c, collected, _ := newGapTestClient(t, &status)
	for i := 1; i <= 3; i++ {
		c.reportManagedIntegrityInCycle(ctx)
		if got := collected.Load(); got != int32(i) {
			t.Fatalf("cycle %d: collector ran %d times, want %d", i, got, i)
		}
	}
}

// TestPushCycleRetriesAFailedIntegrityReport pins that a report the server
// did not take is not counted: the next push cycle sends it again.
func TestPushCycleRetriesAFailedIntegrityReport(t *testing.T) {
	ctx := context.Background()
	var status atomic.Int32
	status.Store(http.StatusInternalServerError)
	c, collected, hits := newGapTestClient(t, &status)
	c.SetIntegrityCycleGap(5 * time.Minute)
	c.reportManagedIntegrityInCycle(ctx)
	if hits.Load() == 0 {
		t.Skip("no stable machine identity on this host: the report is skipped by design")
	}
	status.Store(http.StatusOK)
	c.reportManagedIntegrityInCycle(ctx)
	if got := collected.Load(); got != 2 {
		t.Fatalf("collector ran %d times, want 2 (a failed report is retried at the next cycle)", got)
	}
	c.reportManagedIntegrityInCycle(ctx)
	if got := collected.Load(); got != 2 {
		t.Fatalf("collector ran %d times after a delivered report, want 2", got)
	}
}
