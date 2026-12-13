package store_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// staffsessions_test.go proves the operator's session list and end (fork
// review CLD-1) against Postgres: a member's browser and device sessions are
// listed by method, ending one method leaves the other, every end is logged,
// and the passkey stays valid.

func TestStaffSessionsListAndEnd(t *testing.T) {
	t.Parallel()
	s, pool := newStore(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	staffID, credID := registerTestStaff(t, s, staffauth.RoleOps, 31, now)

	browser, err := s.StartStaffSession(ctx, store.StartStaffSessionInput{
		StaffID: staffID, CredentialID: credID, StoredSignCount: 0, NewSignCount: 1,
		TTL: time.Hour, IdleTTL: 30 * time.Minute, Now: now,
	})
	if err != nil {
		t.Fatalf("StartStaffSession: %v", err)
	}
	device := collectTestDeviceSession(t, s, staffID, credID, 1, 2, now.Add(time.Minute))

	rows, err := s.ListStaffSessions(ctx, staffID, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("ListStaffSessions: %v", err)
	}
	methods := map[string]int{}
	for _, r := range rows {
		methods[r.Method]++
		if r.Credential == "" {
			t.Errorf("row %+v carries no credential tag", r)
		}
	}
	if len(rows) != 2 || methods[staffauth.MethodWebAuthn] != 1 || methods[staffauth.MethodDevice] != 1 {
		t.Fatalf("sessions = %+v, want one browser and one device", rows)
	}
	if _, err := s.ListStaffSessions(ctx, "00000000-0000-4000-8000-000000000000", now); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("list for an unknown member: %v", err)
	}

	// Refusals change nothing.
	if _, err := s.EndStaffSessions(ctx, staffID, staffauth.MethodDevice, "", now); err == nil {
		t.Error("ended without a reason")
	}
	if _, err := s.EndStaffSessions(ctx, staffID, "password", "r", now); err == nil {
		t.Error("ended an unknown method")
	}
	if _, err := s.EndStaffSessions(ctx, "00000000-0000-4000-8000-000000000000", "", "r", now); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("end for an unknown member: %v", err)
	}

	at := now.Add(3 * time.Minute)
	n, err := s.EndStaffSessions(ctx, staffID, staffauth.MethodDevice, "laptop lost", at)
	if err != nil || n != 1 {
		t.Fatalf("EndStaffSessions(device) = %d, %v; want 1", n, err)
	}
	if _, err := s.IntrospectStaffSession(ctx, device.RawSession, at.Add(time.Second), 30*time.Minute); !errors.Is(err, store.ErrStaffSessionInvalid) {
		t.Errorf("device session after end = %v, want invalid", err)
	}
	if _, err := s.IntrospectStaffSession(ctx, browser.RawSession, at.Add(time.Second), 30*time.Minute); err != nil {
		t.Errorf("browser session ended with the device one: %v", err)
	}
	if n, err := s.EndStaffSessions(ctx, staffID, staffauth.MethodDevice, "again", at); err != nil || n != 0 {
		t.Errorf("second device end = %d, %v; want 0", n, err)
	}
	n, err = s.EndStaffSessions(ctx, staffID, "", "offboarding", at.Add(time.Second))
	if err != nil || n != 1 {
		t.Fatalf("EndStaffSessions(all) = %d, %v; want 1", n, err)
	}
	rows, err = s.ListStaffSessions(ctx, staffID, at.Add(2*time.Second))
	if err != nil || len(rows) != 0 {
		t.Fatalf("sessions after end = %+v, %v; want none", rows, err)
	}
	// The passkey is untouched: it is still found for an assertion.
	if _, _, err := s.StaffCredentialForAssertion(ctx, credID); err != nil {
		t.Errorf("passkey after ending sessions: %v", err)
	}
	var ended int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM staff_actions WHERE verb = $1 AND actor = $2 AND subject_staff_id = $3::uuid`,
		string(staffauth.VerbSessionEnded), string(staffauth.ActorOperator), staffID).Scan(&ended); err != nil {
		t.Fatal(err)
	}
	if ended != 3 {
		t.Errorf("operator session.ended rows = %d, want 3 (device, device again, all)", ended)
	}
}

// collectTestDeviceSession runs one staff device login through the store:
// start, begin, approve with credID (its counter stored to next), collect.
func collectTestDeviceSession(t *testing.T, s *store.Store, staffID string, credID []byte, stored, next uint32, now time.Time) store.StaffDeviceSession {
	t.Helper()
	ctx := context.Background()
	sum := sha256.Sum256([]byte("device-code-" + staffID))
	deviceHash := hex.EncodeToString(sum[:])
	const userCode = "BCDF-GHJK"
	if err := s.StartStaffDeviceGrant(ctx, store.StartStaffDeviceInput{
		DeviceHash: deviceHash, UserCode: userCode, Client: "observer-cloud",
		Remote: "203.0.113.7", Network: "net-a", Now: now,
	}); err != nil {
		t.Fatalf("StartStaffDeviceGrant: %v", err)
	}
	if _, err := s.BeginStaffDeviceApproval(ctx, userCode, staffID, "ceremony-device", testChallenge(77), now); err != nil {
		t.Fatalf("BeginStaffDeviceApproval: %v", err)
	}
	if _, err := s.ApproveStaffDeviceGrant(ctx, store.ApproveStaffDeviceInput{
		UserCode: userCode, StaffID: staffID, RawCeremony: "ceremony-device", CredentialID: credID,
		StoredSignCount: stored, NewSignCount: next, Now: now,
	}); err != nil {
		t.Fatalf("ApproveStaffDeviceGrant: %v", err)
	}
	sess, err := s.CollectStaffDeviceGrant(ctx, store.CollectStaffDeviceInput{
		DeviceHash: deviceHash, CollectedFrom: "203.0.113.7", TTL: time.Hour, IdleTTL: 30 * time.Minute, Now: now,
	})
	if err != nil {
		t.Fatalf("CollectStaffDeviceGrant: %v", err)
	}
	return sess
}
