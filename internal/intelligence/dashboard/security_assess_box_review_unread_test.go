//go:build !sbo_omit_security

package dashboard

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// TestBoxReviewBlockSaysAnUnreadableSecretListIsUnread: when the sandbox's secret list
// could not be read, no provider's key reads as missing, plain or ready; each reads as
// unread with the words, and none offers to create a profile.
func TestBoxReviewBlockSaysAnUnreadableSecretListIsUnread(t *testing.T) {
	s := &Server{}
	setup := secassess.BoxSetupFacts{Offered: true, ReviewErr: "read the sandbox's secrets: the node answered 500"}
	js := s.boxReviewBlock(secassess.BoxRequest{}, setup, true, 0, false)
	if len(js.Providers) == 0 {
		t.Fatal("no providers")
	}
	for _, p := range js.Providers {
		if p.Free {
			continue
		}
		if p.Key != "unread" || !strings.Contains(p.KeyWords, "the node answered 500") || p.CanOfferProfile {
			t.Errorf("%s: key %q words %q canOffer %v", p.ID, p.Key, p.KeyWords, p.CanOfferProfile)
		}
	}
}

// TestBoxPlanCarriesAnUnreadableSecretListToTheCore: the seam says the sandbox's secret
// list could not be read. The dashboard hands that to the core, so a plan that holds the
// model review is refused (box_setup_unreadable, with the words) instead of reading every
// key as missing, and a plan with no review is not refused for it.
func TestBoxPlanCarriesAnUnreadableSecretListToTheCore(t *testing.T) {
	h, f := setupBoxHarness(t, "")
	f.facts.Rows[0].Setup.Review = nil
	f.facts.Rows[0].Setup.ReviewErr = "read the sandbox's secrets: the node answered 500"
	p := h.planFor("box_assessment", "&review_model=openai:gpt-5")
	if p.OK || p.Code != secassess.BoxRefusalSetupUnreadable || !strings.Contains(p.Reason, "the node answered 500") {
		t.Fatalf("a plan with the review and an unreadable secret list: ok %v, code %q, reason %q", p.OK, p.Code, p.Reason)
	}
	p = h.planFor("box_assessment", "&steps=sast")
	if !p.OK || p.Box == nil {
		t.Fatalf("a plan with no review was refused for the secret list: ok %v, code %q, reason %q", p.OK, p.Code, p.Reason)
	}
}
