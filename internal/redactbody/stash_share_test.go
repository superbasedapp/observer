package redactbody

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// TestStashPerOrgShare (W23R-3): on a stash shared by many orgs, one org
// that fills its share is refused its next plan while another org's plan is
// still held; a take and an expiry each give the share back.
func TestStashPerOrgShare(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStashBounded(10, 3, time.Minute, func() time.Time { return now })
	for i := range 3 {
		if !s.Put("org-a", fmt.Sprintf("a%d", i), secretPlan()) {
			t.Fatalf("Put a%d refused inside org A's share", i)
		}
	}
	if s.Put("org-a", "a3", secretPlan()) {
		t.Fatal("org A held a plan past its share")
	}
	if !s.Put("org-b", "b0", secretPlan()) {
		t.Fatal("org B was refused because org A filled its own share")
	}
	// A take gives one plan of the share back.
	if _, ok, err := s.Take("org-a", "a0"); !ok || err != nil {
		t.Fatalf("Take a0 = %v, %v", ok, err)
	}
	if !s.Put("org-a", "a3", secretPlan()) {
		t.Fatal("org A was refused after a take freed its share")
	}
	if s.Put("org-a", "a4", secretPlan()) {
		t.Fatal("org A held a plan past its share after the take")
	}
	// An expiry gives the whole share back (and leaves a marker per plan).
	now = now.Add(2 * time.Minute)
	if !s.Put("org-a", "a5", secretPlan()) {
		t.Fatal("org A was refused after its plans expired")
	}
	if got := s.live["org-a"]; got != 1 {
		t.Fatalf("org A live count = %d, want 1 (the new plan)", got)
	}
	if _, _, err := s.Take("org-a", "a1"); !errors.Is(err, ErrPlanExpired) {
		t.Fatalf("an expired plan's take = %v, want ErrPlanExpired", err)
	}
	if _, ok := s.live["org-b"]; ok {
		t.Fatal("org B's expired plan is still counted")
	}
}

// TestStashBoundedDefaults: a per-org share of zero takes DefaultStashPerOrg
// capped at max; NewStash lets one org use the whole bound.
func TestStashBoundedDefaults(t *testing.T) {
	for _, tc := range []struct {
		name        string
		s           *Stash
		max, perOrg int
	}{
		{"defaults", NewStashBounded(0, 0, 0, nil), DefaultStashEntries, DefaultStashPerOrg},
		{"share capped at max", NewStashBounded(100, 500, 0, nil), 100, 100},
		{"share below max", NewStashBounded(100, 7, 0, nil), 100, 7},
		{"single org", NewStash(0, 0, nil), DefaultStashEntries, DefaultStashEntries},
		{"single org sized", NewStash(5, 0, nil), 5, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.s.max != tc.max || tc.s.perOrg != tc.perOrg {
				t.Fatalf("max %d perOrg %d, want %d %d", tc.s.max, tc.s.perOrg, tc.max, tc.perOrg)
			}
		})
	}
	s := NewStash(3, time.Hour, nil)
	for i := range 3 {
		if !s.Put("org", fmt.Sprintf("r%d", i), secretPlan()) {
			t.Fatalf("a single-org stash refused r%d under its bound", i)
		}
	}
}

// TestStashHoldsExpires (W23R-14): Holds expires plans past maxAge first, so
// an old plan is never reported held; the plan's request is still refused
// at its take (ErrPlanExpired).
func TestStashHoldsExpires(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStash(0, time.Minute, func() time.Time { return now })
	if !s.Put("org", "gwi-1", secretPlan()) {
		t.Fatal("Put refused")
	}
	if !s.Holds("org", "gwi-1") {
		t.Fatal("a live plan is not reported held")
	}
	now = now.Add(time.Minute)
	if s.Holds("org", "gwi-1") {
		t.Fatal("a plan past maxAge is reported held")
	}
	if s.Len() != 0 || len(s.live) != 0 {
		t.Fatalf("Len %d, live %v after Holds expired the plan", s.Len(), s.live)
	}
	if _, ok, err := s.Take("org", "gwi-1"); ok || !errors.Is(err, ErrPlanExpired) {
		t.Fatalf("Take = %v, %v; want ErrPlanExpired", ok, err)
	}
}
