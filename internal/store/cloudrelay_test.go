package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// TestCloudRelayStateDefaultsOffAndRoundTrips pins agent migration 262's
// seam (lane CCP-C): a fresh node has no relay record and the pull gate is
// off; only the current consent text can be accepted; revoking turns the
// gate off again and clears the key record; pull outcomes accumulate.
func TestCloudRelayStateDefaultsOffAndRoundTrips(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	st, err := s.GetCloudRelayState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason := cloudrelay.PullAllowed(cloudrelay.PullState{Consent: st.Consent, KeyPresent: true, Registered: true, SignedIn: true}); ok || reason != cloudrelay.ReasonNotOptedIn {
		t.Fatalf("fresh node: (%v, %q)", ok, reason)
	}
	if err := s.AcceptCloudRelayConsent(ctx, "ccp-relay-consent-v0", now); err == nil {
		t.Fatal("an old consent text was accepted")
	}
	if err := s.AcceptCloudRelayConsent(ctx, cloudrelay.ConsentVersion, now); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCloudRelayRegistered(ctx, "0123456789abcdef", "sborpk1_x", now); err != nil {
		t.Fatal(err)
	}
	c, err := s.CloudRelayConsent(ctx)
	if err != nil || !cloudrelay.ConsentLive(c) {
		t.Fatalf("consent %+v %v", c, err)
	}
	for i := 0; i < 2; i++ {
		if err := s.RecordCloudRelayPull(ctx, CloudRelayPullOutcome{Frames: 2, Rows: 10, Rejected: 1}, now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	st, _ = s.GetCloudRelayState(ctx)
	if st.KeyID != "0123456789abcdef" || st.TotalFrames != 4 || st.TotalRows != 20 || st.LastRejected != 1 || st.LastPullAt.IsZero() {
		t.Fatalf("state %+v", st)
	}
	if err := s.RevokeCloudRelay(ctx, now.Add(time.Hour), false); err != nil {
		t.Fatal(err)
	}
	st, _ = s.GetCloudRelayState(ctx)
	if cloudrelay.ConsentLive(st.Consent) || st.KeyID != "" || st.PublicKey != "" || st.TotalRows != 20 || !st.PendingRevokeAt.IsZero() {
		t.Fatalf("after revoke %+v", st)
	}
	// A disable that could not reach the relay leaves a pending revoke
	// (finding D6) until a retry clears it.
	if err := s.RevokeCloudRelay(ctx, now.Add(90*time.Minute), true); err != nil {
		t.Fatal(err)
	}
	if st, _ = s.GetCloudRelayState(ctx); st.PendingRevokeAt.IsZero() {
		t.Fatal("no pending revoke recorded")
	}
	if err := s.ClearCloudRelayPendingRevoke(ctx, now.Add(100*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if st, _ = s.GetCloudRelayState(ctx); !st.PendingRevokeAt.IsZero() {
		t.Fatal("pending revoke not cleared")
	}
	// Accepting again turns it back on.
	if err := s.AcceptCloudRelayConsent(ctx, cloudrelay.ConsentVersion, now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.CloudRelayConsent(ctx); !cloudrelay.ConsentLive(c) {
		t.Fatal("re-accept did not turn the consent back on")
	}
	// Another computer took the inbox (finding D1): marked, then cleared by
	// a new registration.
	if err := s.MarkCloudRelayRegisteredElsewhere(ctx, now.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if st, _ = s.GetCloudRelayState(ctx); st.RegisteredElsewhereAt.IsZero() {
		t.Fatal("registered elsewhere not recorded")
	}
	if err := s.SetCloudRelayRegistered(ctx, "fedcba9876543210", "sborpk1_y", now.Add(4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if st, _ = s.GetCloudRelayState(ctx); !st.RegisteredElsewhereAt.IsZero() {
		t.Fatal("a new registration kept the registered-elsewhere mark")
	}
}

// TestCloudRelayEventsAudit: every refused or dropped frame leaves an audit
// row (frame id, reason, key id; nothing else), and the counters split the
// sender-MAC refusals and the cap drops out (findings D2, D3).
func TestCloudRelayEventsAudit(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	err := s.RecordCloudRelayPull(ctx, CloudRelayPullOutcome{
		Frames: 3, Rejected: 2, RejectedMAC: 1, Dropped: 1, KeyID: "0123456789abcdef",
		Events: []CloudRelayEvent{{FrameID: "f1", Reason: "sender_mac_invalid"}, {FrameID: "f2", Reason: "unreadable"}, {FrameID: "f3", Reason: "landing_cap"}},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := s.CloudRelayEvents(ctx, 10)
	if err != nil || len(ev) != 3 || ev[0].FrameID != "f3" || ev[0].Reason != "landing_cap" || ev[2].KeyID != "0123456789abcdef" {
		t.Fatalf("events %+v %v", ev, err)
	}
	st, _ := s.GetCloudRelayState(ctx)
	if st.TotalRejected != 2 || st.TotalRejectedMAC != 1 || st.TotalDropped != 1 || st.LastDropped != 1 {
		t.Fatalf("counters %+v", st)
	}
}

// TestLandRelayEnvelopeDailyCap (finding D2): relay batches land under the
// relay's own daily cap, not the ship-token lifetime cap; a batch that would
// cross it lands nothing; the count resets on a new UTC day.
func TestLandRelayEnvelopeDailyCap(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	tok := cloudrelay.LandingTokenID("0123456789abcdef")
	env := func(sid string, n int) orgcontract.PushEnvelope {
		e := orgcontract.PushEnvelope{Sessions: []orgcontract.SessionRow{{ID: sid, Tool: "claude-code", ExecutionLocation: "vendor_cloud"}}}
		for i := 0; i < n; i++ {
			e.Actions = append(e.Actions, orgcontract.ActionRow{SessionID: sid, SourceEventID: fmt.Sprintf("%s-%d", sid, i), Timestamp: "2026-11-30T10:00:00Z", Tool: "claude-code", ActionType: "read_file", Success: true})
		}
		return e
	}
	// The ship-token lifetime cap does not apply to the relay.
	prev := cloudSessionRowCap
	cloudSessionRowCap = 1
	t.Cleanup(func() { cloudSessionRowCap = prev })
	if res, err := s.LandRelayEnvelope(ctx, env("cc-r1", 3), tok, 5, now); err != nil || res.Ingest.ActionsInserted != 3 {
		t.Fatalf("first batch: %+v %v", res, err)
	}
	var capErr RelayLandingCapError
	if _, err := s.LandRelayEnvelope(ctx, env("cc-r2", 3), tok, 5, now); !errors.As(err, &capErr) || capErr.Used != 3 {
		t.Fatalf("over the cap: %v", err)
	}
	if via, _ := s.SessionReportedVia(ctx, "cc-r2"); via != "" {
		t.Fatal("a refused batch landed")
	}
	if res, err := s.LandRelayEnvelope(ctx, env("cc-r2", 3), tok, 5, now.Add(24*time.Hour)); err != nil || res.Ingest.ActionsInserted != 3 {
		t.Fatalf("next day: %+v %v", res, err)
	}
}
