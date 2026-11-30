package api

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	"github.com/marmutapp/superbased-observer/internal/entitlements"
)

// TestStaffComponentPlan (lane AIGW-A): one case per plan the staff card
// words differently. The AI gateway is in Personal Free (behind the email
// gate), Personal Pro and Business v3; Business v1 lists it at a 0
// allowance, so it is not in the plan; the team floor does not hold it.
func TestStaffComponentPlan(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	detail := func(kind, plan string, v int) store.StaffOrgDetail {
		d := store.StaffOrgDetail{Org: store.StaffOrg{Kind: kind}}
		if plan == "" {
			return d
		}
		b, err := entitlements.Compose(plan, v, "org-1", now.Unix()-60, now.Unix()-60, 0)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(b)
		d.Entitlements = &store.StaffSignedDoc{Version: 1, Body: raw}
		return d
	}
	for _, c := range []struct {
		name          string
		d             store.StaffOrgDetail
		in, emailGate bool
	}{
		{"personal floor", detail("personal", "", 0), true, true},
		{"personal pro v3", detail("personal", "personal_pro", 3), true, false},
		{"business v3", detail("team", "business", 3), true, false},
		{"business v1 (0 allowance)", detail("team", "business", 1), false, false},
		{"team floor", detail("team", "", 0), false, false},
	} {
		e, ok := staffOrgPlan(c.d, now)
		got := componentPlan(e, ok, entitlements.CapabilityAIGateway)
		if !got.Known || got.InPlan != c.in || got.EmailGate != c.emailGate {
			t.Errorf("%s: %+v, want in %v email gate %v", c.name, got, c.in, c.emailGate)
		}
	}
	bad := store.StaffOrgDetail{Org: store.StaffOrg{Kind: "personal"}, Entitlements: &store.StaffSignedDoc{Body: json.RawMessage(`{"plan":`)}}
	if e, ok := staffOrgPlan(bad, now); ok || componentPlan(e, ok, entitlements.CapabilityAIGateway).Known {
		t.Error("an unreadable stored document read as known")
	}
}
