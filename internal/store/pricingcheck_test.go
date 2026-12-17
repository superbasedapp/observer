package store

import (
	"context"
	"testing"
	"time"
)

// TestRecordPricingCheckKeepsTheLastGoodCheck pins the seam: an ok check moves
// good_at and clears the reason; a failed or refused one keeps the last good_at
// so "has not answered since" stays true; an unknown source or outcome is
// refused.
func TestRecordPricingCheckKeepsTheLastGoodCheck(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)
	t0 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	if err := s.RecordPricingCheck(ctx, PricingCheckSourceOrganization, PricingCheckOK, "ignored", t0); err != nil {
		t.Fatal(err)
	}
	t1 := t0.Add(48 * time.Hour)
	if err := s.RecordPricingCheck(ctx, PricingCheckSourceOrganization, PricingCheckFailed, "the server did not answer", t1); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadPricingChecks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := got[PricingCheckSourceOrganization]
	if !c.CheckedAt.Equal(t1) || c.Outcome != PricingCheckFailed || c.Reason != "the server did not answer" || !c.GoodAt.Equal(t0) {
		t.Fatalf("check = %+v, want checked %v failed with the reason, good at %v", c, t1, t0)
	}
	if _, ok := got[PricingCheckSourcePriceList]; ok {
		t.Fatal("a source never checked must be absent")
	}
	if err := s.RecordPricingCheck(ctx, "elsewhere", PricingCheckOK, "", t1); err == nil {
		t.Fatal("an unknown source must be refused")
	}
	if err := s.RecordPricingCheck(ctx, PricingCheckSourcePriceList, "maybe", "", t1); err == nil {
		t.Fatal("an unknown outcome must be refused")
	}
}
