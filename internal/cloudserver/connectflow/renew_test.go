package connectflow

import (
	"testing"
	"time"
)

// TestRenewDecision has one case per renewRules row, plus the boundaries.
func TestRenewDecision(t *testing.T) {
	now := time.Date(2026, 12, 2, 8, 7, 0, 0, time.UTC)
	ptr := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	base := func() RenewFacts {
		return RenewFacts{Renewable: true, ExpiresAt: now.Add(-time.Hour), AccountStatus: "active", Now: now}
	}
	cases := []struct {
		name string
		mut  func(f *RenewFacts)
		want RenewVerdict
	}{
		{"account closed", func(f *RenewFacts) { f.AccountStatus = "closed" }, RenewAccountClosed},
		{"account deleted", func(f *RenewFacts) { f.AccountStatus = "deleted" }, RenewAccountClosed},
		{"account suspended", func(f *RenewFacts) { f.AccountStatus = "suspended" }, RenewAccountSuspended},
		{"an unknown status is refused, never renewed", func(f *RenewFacts) { f.AccountStatus = "" }, RenewAccountSuspended},
		{"device revoked, even though its token was revoked with it", func(f *RenewFacts) {
			f.DeviceRevoked, f.RevokedAt = true, ptr(-time.Minute)
		}, RenewDeviceRevoked},
		{"not a renewable chain (a WorkOS or --dev-token token)", func(f *RenewFacts) { f.Renewable = false }, RenewNotOffered},
		{"renewed again inside the grace, successor still live", func(f *RenewFacts) {
			f.RenewedAt, f.RevokedAt, f.Successor = ptr(-RenewGrace), ptr(-RenewGrace), SuccessorLive
		}, RenewRepeat},
		{"inside the grace but the successor was signed out (M1)", func(f *RenewFacts) {
			f.RenewedAt, f.RevokedAt, f.Successor = ptr(-time.Second), ptr(-time.Second), SuccessorRevoked
		}, RenewSignInRevoked},
		{"inside the grace but the successor was renewed already", func(f *RenewFacts) {
			f.RenewedAt, f.RevokedAt, f.Successor = ptr(-time.Second), ptr(-time.Second), SuccessorRenewed
		}, RenewAlreadyRenewed},
		{"inside the grace with no recorded successor never forks", func(f *RenewFacts) {
			f.RenewedAt, f.RevokedAt = ptr(-time.Second), ptr(-time.Second)
		}, RenewAlreadyRenewed},
		{"after the grace a signed-out successor still says signed out", func(f *RenewFacts) {
			f.RenewedAt, f.RevokedAt, f.Successor = ptr(-time.Hour), ptr(-time.Hour), SuccessorRevoked
		}, RenewSignInRevoked},
		{"renewed before the grace", func(f *RenewFacts) {
			f.RenewedAt, f.RevokedAt, f.Successor = ptr(-RenewGrace-time.Second), ptr(-RenewGrace-time.Second), SuccessorLive
		}, RenewAlreadyRenewed},
		{"signed out", func(f *RenewFacts) { f.RevokedAt = ptr(-time.Minute) }, RenewSignInRevoked},
		{"idle limit reached exactly", func(f *RenewFacts) { f.ExpiresAt = now.Add(-DefaultRenewIdle) }, RenewIdleExpired},
		{"idle limit not yet reached", func(f *RenewFacts) { f.ExpiresAt = now.Add(-DefaultRenewIdle + time.Second) }, RenewOK},
		{"an operator idle limit", func(f *RenewFacts) { f.IdleLimit = 24 * time.Hour; f.ExpiresAt = now.Add(-25 * time.Hour) }, RenewIdleExpired},
		{"expired an hour ago (the live case)", func(*RenewFacts) {}, RenewOK},
		{"a still-valid token renews", func(f *RenewFacts) { f.ExpiresAt = now.Add(time.Minute) }, RenewOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := base()
			tc.mut(&f)
			if got := RenewDecision(f); got != tc.want {
				t.Fatalf("RenewDecision = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestEveryRenewRuleIsReachable keeps the table and the cases in step.
func TestEveryRenewRuleIsReachable(t *testing.T) {
	want := map[RenewVerdict]bool{}
	for _, r := range renewRules {
		want[r.verdict] = true
	}
	for _, v := range []RenewVerdict{
		RenewOK, RenewRepeat, RenewAccountClosed, RenewAccountSuspended, RenewDeviceRevoked,
		RenewAlreadyRenewed, RenewSignInRevoked, RenewNotOffered, RenewIdleExpired,
	} {
		if !want[v] {
			t.Errorf("verdict %q has no rule", v)
		}
		delete(want, v)
	}
	for v := range want {
		t.Errorf("rule verdict %q is not in the closed list", v)
	}
	if !RenewOK.Grants() || !RenewRepeat.Grants() || RenewIdleExpired.Grants() {
		t.Error("Grants is wrong")
	}
}
