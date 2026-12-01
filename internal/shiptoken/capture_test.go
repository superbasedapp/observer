package shiptoken

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// TestCaptureTokenRules is the cloud capture token's rule table (lane
// CCP-B, ruling CCP-Q2), one row each: expired, overlapping, revoked, wrong
// org, wrong route. The org and route rows are the token-shape half of the
// rule; the route and store halves are pinned in the org server's
// cloudsession_capture_test.go.
func TestCaptureTokenRules(t *testing.T) {
	cap1, err := GenerateKind(bytes.NewReader(bytes.Repeat([]byte{3}, 64)), KindCloudCapture)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	created := now.Add(-time.Hour)
	expires := created.Add(ClampLifetimeKind(KindCloudCapture, 0))
	for _, c := range []struct {
		name string
		run  func(t *testing.T)
	}{
		{"expired: refused ship_token_expired at and after expiry", func(t *testing.T) {
			if got := RefusalCode(StatusAt(expires, expires, time.Time{})); got != CodeExpired {
				t.Fatalf("code = %q", got)
			}
			if got := RefusalCode(StatusAt(expires.Add(-time.Second), expires, time.Time{})); got != "" {
				t.Fatalf("live token refused %q", got)
			}
			if expires.Sub(created) != 30*24*time.Hour {
				t.Fatalf("default lifetime %v, want 30 days", expires.Sub(created))
			}
			if ClampLifetimeKind(KindCloudCapture, 365*24*time.Hour) != 90*24*time.Hour {
				t.Fatal("lifetime not capped at 90 days")
			}
		}},
		{"overlapping: two live tokens allowed, a third refused", func(t *testing.T) {
			if !CaptureMintAllowed(0) || !CaptureMintAllowed(1) || CaptureMintAllowed(2) || CaptureMintAllowed(3) {
				t.Fatal("overlap rule wrong")
			}
		}},
		{"revoked: refused ship_token_revoked, revocation wins over expiry", func(t *testing.T) {
			if got := RefusalCode(StatusAt(now, expires, now.Add(-time.Minute))); got != CodeRevoked {
				t.Fatalf("code = %q", got)
			}
			if got := RefusalCode(StatusAt(expires.Add(time.Hour), expires, now)); got != CodeRevoked {
				t.Fatalf("code = %q", got)
			}
		}},
		{"wrong org: the stored digest is the only key, so another org's lookup finds nothing", func(t *testing.T) {
			// The token carries no org: the destination finds it only by
			// Hash within the request's org (shiptokenstore.ByHash), so
			// the same secret presented to another org is unknown there.
			if strings.Contains(cap1.Token, "org") || Hash(cap1.Token) != cap1.Hash {
				t.Fatal("token shape changed")
			}
		}},
		{"wrong route: no other credential parser accepts a capture token", func(t *testing.T) {
			if _, err := Parse(cap1.Token); err == nil {
				t.Fatal("ship-token parser accepted a capture token")
			}
			if _, err := ParseKind(cap1.Token, KindTelemetry); err == nil {
				t.Fatal("telemetry parser accepted a capture token")
			}
			if _, err := FromAuthorizationKind("Bearer "+cap1.Token, KindCloudCapture); err != nil {
				t.Fatalf("capture parser refused its own token: %v", err)
			}
			if !ValidIDKind(cap1.ID, KindCloudCapture) || ValidID(cap1.ID) || ValidIDKind(cap1.ID, KindTelemetry) {
				t.Fatalf("id %q shape wrong", cap1.ID)
			}
		}},
	} {
		t.Run(c.name, c.run)
	}
}

func TestClampCaptureRowCap(t *testing.T) {
	for _, c := range []struct{ in, want int64 }{
		{0, CaptureDefaultRowCap},
		{-1, CaptureDefaultRowCap},
		{5, CaptureMinRowCap},
		{1 << 40, CaptureMaxRowCap},
		{123_456, 123_456},
	} {
		if got := ClampCaptureRowCap(c.in); got != c.want {
			t.Fatalf("ClampCaptureRowCap(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

// TestResolveClaim is the claim-resolution table, one row each.
func TestResolveClaim(t *testing.T) {
	ok := ClaimedMember{Found: true, UserID: "u-1", Active: true, Enrolled: true}
	for _, c := range []struct {
		name     string
		email    string
		m        ClaimedMember
		wantUser string
		wantCode string
	}{
		{"no claim", "", ok, "", CodeCaptureClaimMissing},
		{"unmatched", "x@acme.example", ClaimedMember{}, "", CodeCaptureClaimUnmatched},
		{"inactive", "x@acme.example", ClaimedMember{Found: true, UserID: "u-1", Enrolled: true}, "", CodeCaptureClaimInactive},
		{"no node", "x@acme.example", ClaimedMember{Found: true, UserID: "u-1", Active: true}, "", CodeCaptureClaimNoNode},
		{"attributed", "x@acme.example", ok, "u-1", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			u, code := ResolveClaim(c.email, c.m)
			if u != c.wantUser || code != c.wantCode {
				t.Fatalf("ResolveClaim = (%q, %q), want (%q, %q)", u, code, c.wantUser, c.wantCode)
			}
		})
	}
	if len(ClaimRuleNames()) != 4 {
		t.Fatalf("rules = %v", ClaimRuleNames())
	}
}

// TestClaimFrom is the claim-source table.
func TestClaimFrom(t *testing.T) {
	acct := func(emails ...string) orgcontract.PushEnvelope {
		var env orgcontract.PushEnvelope
		for _, e := range emails {
			env.SessionToolAccounts = append(env.SessionToolAccounts, orgcontract.SessionToolAccountRow{Email: e})
		}
		return env
	}
	for _, c := range []struct {
		name, header string
		env          orgcontract.PushEnvelope
		email, src   string
	}{
		{"header wins", " Dev@Acme.Example ", acct("other@acme.example"), "dev@acme.example", ClaimSourceHeader},
		{"one tool account email", "", acct("dev@acme.example", "DEV@acme.example", ""), "dev@acme.example", ClaimSourceToolAccount},
		{"two different emails are no claim", "", acct("a@acme.example", "b@acme.example"), "", ClaimSourceNone},
		{"a malformed header falls through", "Dev <dev@acme.example>", acct("dev@acme.example"), "dev@acme.example", ClaimSourceToolAccount},
		{"nothing", "", orgcontract.PushEnvelope{}, "", ClaimSourceNone},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, s := ClaimFrom(c.header, c.env)
			if e != c.email || s != c.src {
				t.Fatalf("ClaimFrom = (%q, %q), want (%q, %q)", e, s, c.email, c.src)
			}
		})
	}
	for _, bad := range []string{"no-at", "a@b@c", "a b@c.d", "a@c\x00.de", strings.Repeat("a", 250) + "@c.de"} {
		if NormalizeClaim(bad) != "" {
			t.Fatalf("NormalizeClaim(%q) accepted", bad)
		}
	}
}

func TestDeliveryVocabulary(t *testing.T) {
	if strings.Join(Deliveries(), ",") != "claude_plugin" {
		t.Fatalf("deliveries = %v", Deliveries())
	}
	for _, c := range []struct{ in, want string }{
		{"claude-plugin", DeliveryClaudePlugin},
		{" Claude_Plugin ", DeliveryClaudePlugin},
		{"", DeliveryUnspecified},
		{"github_actions", DeliveryUnspecified},
		{"unspecified", DeliveryUnspecified},
	} {
		if got := DeliveryFrom(c.in); got != c.want {
			t.Fatalf("DeliveryFrom(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if ValidDelivery(DeliveryUnspecified) {
		t.Fatal("unspecified must not be mintable")
	}
}
