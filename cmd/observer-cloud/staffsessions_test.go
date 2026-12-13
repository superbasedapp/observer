package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// fakeSessionStore answers the session list and records the end call.
type fakeSessionStore struct {
	rows      []store.StaffSessionRow
	listErr   error
	endCalls  int
	endMethod string
	endReason string
	ended     int
	endErr    error
}

func (f *fakeSessionStore) ListStaffSessions(context.Context, string, time.Time) ([]store.StaffSessionRow, error) {
	return f.rows, f.listErr
}

func (f *fakeSessionStore) EndStaffSessions(_ context.Context, _, method, reason string, _ time.Time) (int, error) {
	f.endCalls++
	f.endMethod, f.endReason = method, reason
	return f.ended, f.endErr
}

func TestRunStaffSessions(t *testing.T) {
	now := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	f := &fakeSessionStore{rows: []store.StaffSessionRow{
		{Method: staffauth.MethodDevice, Credential: "0a0b", CreatedAt: now, LastSeenAt: now, IdleExpiresAt: now.Add(time.Hour), ExpiresAt: now.Add(8 * time.Hour)},
		{Method: staffauth.MethodWebAuthn, Credential: "0c0d", CreatedAt: now, LastSeenAt: now, IdleExpiresAt: now.Add(9 * time.Hour), ExpiresAt: now.Add(8 * time.Hour)},
	}}
	var out bytes.Buffer
	if err := runStaffSessions(context.Background(), f, "s1", now, &out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"cli      passkey 0a0b", "ends 2026-12-11T10:00:00Z", "browser  passkey 0c0d", "ends 2026-12-11T17:00:00Z", "2 live session(s) for staff member s1"} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	f.listErr = store.ErrNotFound
	if err := runStaffSessions(context.Background(), f, "s9", now, &out); err == nil || !strings.Contains(err.Error(), "no staff member s9") {
		t.Errorf("unknown member: %v", err)
	}
}

func TestRunStaffEndSessions(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name       string
		flags      staffEndSessionsFlags
		wantErr    string
		wantMethod string
	}{
		{name: "no staff id", flags: staffEndSessionsFlags{method: "cli", reason: "r"}, wantErr: "--staff-id"},
		{name: "unknown method", flags: staffEndSessionsFlags{staffID: "s1", method: "password", reason: "r"}, wantErr: "--method"},
		{name: "no reason", flags: staffEndSessionsFlags{staffID: "s1", method: "cli"}, wantErr: "--reason"},
		{name: "cli", flags: staffEndSessionsFlags{staffID: "s1", method: "cli", reason: "laptop lost"}, wantMethod: staffauth.MethodDevice},
		{name: "browser", flags: staffEndSessionsFlags{staffID: "s1", method: "Browser", reason: "r"}, wantMethod: staffauth.MethodWebAuthn},
		{name: "all", flags: staffEndSessionsFlags{staffID: "s1", method: "all", reason: "r"}, wantMethod: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeSessionStore{ended: 2}
			var out bytes.Buffer
			err := runStaffEndSessions(context.Background(), f, tc.flags, now, &out)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || f.endCalls != 0 {
					t.Fatalf("err = %v, calls = %d; want a %s refusal and no call", err, f.endCalls, tc.wantErr)
				}
				return
			}
			if err != nil || f.endCalls != 1 || f.endMethod != tc.wantMethod || f.endReason != tc.flags.reason {
				t.Fatalf("err = %v, calls = %d, method = %q, reason = %q", err, f.endCalls, f.endMethod, f.endReason)
			}
			if !strings.Contains(out.String(), "ended 2 ") {
				t.Errorf("output = %q", out.String())
			}
		})
	}
	f := &fakeSessionStore{endErr: store.ErrNotFound}
	if err := runStaffEndSessions(context.Background(), f, staffEndSessionsFlags{staffID: "s9", method: "all", reason: "r"}, now, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "no staff member s9") {
		t.Errorf("unknown member: %v", err)
	}
}

func TestStaffEndSessionsDefaultsToCLI(t *testing.T) {
	cmd := newStaffEndSessionsCmd()
	if got := cmd.Flags().Lookup("method").DefValue; got != "cli" {
		t.Errorf("--method default = %q, want cli", got)
	}
}
