package sandhold

import (
	"context"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// contract_offer_test.go replays SandHold's offer vectors as tests of the
// client only (single billing, docs/credits-billing.md): the offer before
// an account exists (signup-offer), where an account stands (offer,
// offer-none), and the refusals once the free credit is over or Vault is
// asked for without a card. The node's own billing words are parsed and
// checked here; what Observer shows is the usage-credits wording, never
// SandHold's prices, its card check or its billing page.

// noSandholdBilling fails when a line says what the single-billing ruling
// keeps off every Observer surface.
func noSandholdBilling(t *testing.T, what, line string) {
	t.Helper()
	for _, banned := range []string{"$1 ", "$1.00", "card check", "refunded", "top-up", "top up", "/app/#/billing", "SandHold plan", "SandHold invoice", "verified month", "first month free"} {
		if strings.Contains(line, banned) {
			t.Errorf("%s says %q: %q", what, banned, line)
		}
	}
}

// TestContractSignupOffer: the node's offer parses, and reads as the
// credits terms with the Starter limits.
func TestContractSignupOffer(t *testing.T) {
	info, err := contractNode(t, loadVector(t, "signup-offer")).Signup(context.Background())
	if err != nil || info == nil || !info.SelfServe || !info.SignupClosed || !info.InviteAccepted || info.Offer == nil {
		t.Fatalf("signup %+v %v", info, err)
	}
	o := info.Offer
	if o.BillingOff || o.TopUpUSD != 20 || o.TopUpBelowUSD != 5 || o.FreeLimits == nil || o.FreeLimits.MaxRunMinutes != 30 || o.FreeLimits.AtOnce != 2 || o.FreeLimits.PerDay != 20 ||
		o.Starter == nil || o.Verified == nil || o.CardSkips != 0 ||
		!strings.HasPrefix(o.Expect, "The $1.00 card check is refunded at once.") || !strings.Contains(o.Expect, "charged $20 each time your balance falls below $5") {
		t.Errorf("offer %+v %+v", o, o.FreeLimits)
	}
	line := o.Line()
	if !strings.HasPrefix(line, CreditsTerms+" Starter limits: Sealed") {
		t.Errorf("line %q", line)
	}
	noSandholdBilling(t, "the signup offer", line)
}

// TestContractSignupOfferBillingOff: a node with billing off draws nothing
// from the credits, and says so.
func TestContractSignupOfferBillingOff(t *testing.T) {
	info, err := contractNode(t, loadVector(t, "signup-offer-billing-off")).Signup(context.Background())
	if err != nil || info == nil || info.Offer == nil {
		t.Fatalf("signup %+v %v", info, err)
	}
	o := info.Offer
	if !o.BillingOff || o.Starter == nil || o.FreeSandboxes != 0 || o.FreeDays != 14 || o.FreeLimits == nil || o.FreeLimits.Kind != "starter" {
		t.Fatalf("offer %+v %+v", o, o.FreeLimits)
	}
	if !strings.HasPrefix(o.Expect, "Billing is off on this node, so no card is taken") {
		t.Errorf("expect %q", o.Expect)
	}
	line := o.Line()
	if !strings.HasPrefix(line, "This node does not bill: its sandboxes draw nothing from your usage credits") || strings.Contains(line, CreditsTerms) {
		t.Errorf("line %q", line)
	}
	noSandholdBilling(t, "the billing-off offer", line)
}

// TestContractOfferBillingOff: the plan on a node with billing off has no
// card line and no grant line.
func TestContractOfferBillingOff(t *testing.T) {
	p, err := contractNode(t, loadVector(t, "offer-billing-off")).Offer(context.Background())
	if err != nil || p == nil {
		t.Fatalf("offer %+v %v", p, err)
	}
	if !p.BillingOff || p.Grant != "starter" || !p.FreeUse || p.CardLine() != "" || p.GrantLine() != "" {
		t.Errorf("plan %+v", p)
	}
	if l := p.ChargesLine(); !strings.HasPrefix(l, "This node does not bill") {
		t.Errorf("charges line %q", l)
	}
	if !strings.Contains(p.Expect, "Every account keeps the Starter limits") {
		t.Errorf("the node's expect was not parsed: %q", p.Expect)
	}
}

// TestContractPrepaidRefusals: the balance and Starter refusals are plan
// refusals with the node's words, and Observer's line is the credits fix.
func TestContractPrepaidRefusals(t *testing.T) {
	for name, code := range map[string]string{"sandbox-create-balance-empty": CodeBalanceEmpty, "sandbox-create-starter-ended-billing-off": CodeStarterEnded} {
		v := loadVector(t, name)
		_, err := contractBox(t, v).Create(context.Background(), sandboxremote.BoxSpec{TimeoutSeconds: 600, Tier: vocab.TierInternet})
		ae, ok := PlanRefusal(err)
		if !ok || ae.Code != code || ae.Msg == "" || ae.Fix == "" {
			t.Errorf("%s: err %v (%#v)", name, err, ae)
			continue
		}
		if l := CreditsRefusalLine(ae.Code); !strings.Contains(l, CreditsBillingPage) {
			t.Errorf("%s: credits line %q", name, l)
		}
	}
}

// TestContractOffer: the account's plan parses; Observer's lines are the
// credits wording and the Billing page, never the node's page.
func TestContractOffer(t *testing.T) {
	c := contractNode(t, loadVector(t, "offer"))
	p, err := c.Offer(context.Background())
	if err != nil || p == nil {
		t.Fatalf("offer %+v %v", p, err)
	}
	if !p.InFreeMonth || p.Grant != "starter" || p.DaysLeft != 12 || p.SkipsLeft != 0 || p.Card != "none" || !p.CardGate || p.FreeUntil == nil || p.Summary == "" {
		t.Errorf("plan %+v", p)
	}
	if p.BillingOff || p.BalanceUSD != 10 || p.AutoTopUp == nil || !p.AutoTopUp.Enabled || p.AutoTopUp.AmountUSD != 20 || p.AutoTopUp.BelowUSD != 5 ||
		!strings.HasPrefix(p.Expect, "The $1.00 card check is refunded at once.") {
		t.Errorf("prepaid %+v %+v", p, p.AutoTopUp)
	}
	if p.ChargesLine() != CreditsTerms {
		t.Errorf("charges line %q", p.ChargesLine())
	}
	if l := p.GrantLine(); l != "Your account is on the Starter credit (no card on file)." {
		t.Errorf("grant line %q", l)
	}
	if l := p.CardLine(); l != "Add a card any time on the Billing page for $80 of credit in all: "+CreditsBillingPage+"." {
		t.Errorf("card line %q", l)
	}
	if l := p.LimitsLine(); !strings.HasPrefix(l, "Starter limits: Sealed, 2 at a time") {
		t.Errorf("limits line %q", l)
	}
	for _, l := range []string{p.ChargesLine(), p.GrantLine(), p.CardLine(), p.LimitsLine()} {
		noSandholdBilling(t, "the plan", l)
		if strings.Contains(l, c.URL) {
			t.Errorf("a plan line names the node's own page: %q", l)
		}
	}
	p.CardNeeded = true
	if l := p.CardLine(); !strings.HasPrefix(l, "Your free credit has ended. Add a card on the Billing page to keep going: "+CreditsBillingPage) {
		t.Errorf("card line %q", l)
	}
	p.Card = "checked"
	if l := p.CardLine(); l != "" {
		t.Errorf("checked card line %q", l)
	}
}

// TestContractOfferNone: an org without the offer is nil, not an error.
func TestContractOfferNone(t *testing.T) {
	p, err := contractNode(t, loadVector(t, "offer-none")).Offer(context.Background())
	if err != nil || p != nil {
		t.Fatalf("offer %+v %v", p, err)
	}
}

// TestContractStarterEnded: the refusal once the Starter is over reaches
// the caller with its code and the node's words, and is a plan refusal.
func TestContractStarterEnded(t *testing.T) {
	v := loadVector(t, "sandbox-create-starter-ended")
	b := contractBox(t, v)
	_, err := b.Create(context.Background(), sandboxremote.BoxSpec{TimeoutSeconds: 600, Tier: vocab.TierInternet})
	ae, ok := PlanRefusal(err)
	if !ok || ae.Code != CodeStarterEnded || ae.Status != 402 || !strings.Contains(ae.Msg, "Starter grant is over") || !strings.Contains(ae.Fix, "/app/#/billing") {
		t.Fatalf("err %v (%#v)", err, ae)
	}
	l := CreditsRefusalLine(ae.Code)
	if !strings.Contains(l, CreditsBillingPage) {
		t.Errorf("credits line %q", l)
	}
	noSandholdBilling(t, "the starter-ended line", l)
}

// TestContractVaultNeedsCard: Vault asked for on the Starter is a plan
// refusal whose fix is a card on the Billing page.
func TestContractVaultNeedsCard(t *testing.T) {
	v := loadVector(t, "sandbox-create-vault-needs-card")
	_, err := contractBox(t, v).Create(context.Background(), sandboxremote.BoxSpec{TimeoutSeconds: 600, Tier: vocab.TierInternet, Isolation: vocab.ClassHWVM})
	ae, ok := PlanRefusal(err)
	if !ok || ae.Code != CodeVaultNeedsCard || ae.Status != 403 || !strings.Contains(ae.Fix, "card") {
		t.Fatalf("err %v (%#v)", err, ae)
	}
	if l := CreditsRefusalLine(ae.Code); !strings.HasPrefix(l, "Vault needs a card on file.") {
		t.Errorf("credits line %q", l)
	}
}
