package sandhold

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// offer_credits_test.go: the offer's lines in usage-credits words (single
// billing, docs/credits-billing.md), from the sample offers SandHold's nodes
// send.

// A node that only simulates charges (charges "dummy").
const dummyOfferJSON = `{"allowanceUsd":80,"billingOff":false,"cardCheckUsd":1,"cardGate":false,"cardSkips":5,"charges":"dummy","expect":"Preview: charges are simulated, so no card is needed and none is charged.","freeDays":30}`

// The Starter offer as a node with it sends it: the older fields stay,
// with cardSkips and freeSandboxes at 0.
const starterOfferJSON = `{"allowanceUsd":80,"billingOff":false,"cardCheckUsd":1,"cardGate":true,"cardSkips":0,"freeDays":30,` +
	`"starter":{"kind":"starter","creditUsd":10,"days":14,"tiers":["sealed"],"network":"allowlist","maxRunMinutes":30,` +
	`"cpu":"1","memory":"2Gi","disk":"10Gi","atOnce":2,"perDay":20,"cpuThrottle":{"abovePercent":80,"afterMinutes":10,"toPercent":25}},` +
	`"verified":{"kind":"verified","creditUsd":80,"days":30,"tiers":["shared","shielded","sealed","vault"],"network":"per_domain",` +
	`"maxRunMinutes":120,"cpu":"2","memory":"4Gi","disk":"20Gi","atOnce":4,"perDay":0}}`

// TestPublicOfferLineDummyCharges: a node that only simulates charges draws
// nothing from the credits; one that charges for real states the credits
// terms, never its own card check.
func TestPublicOfferLineDummyCharges(t *testing.T) {
	var o PublicOffer
	if err := json.Unmarshal([]byte(dummyOfferJSON), &o); err != nil {
		t.Fatal(err)
	}
	if got, want := o.Line(), "This node only simulates charges for now: its sandboxes draw nothing from your usage credits."; got != want {
		t.Fatalf("dummy charges: %q, want %q", got, want)
	}
	o.Charges = ""
	if got := o.Line(); got != CreditsTerms {
		t.Fatalf("real charges: %q", got)
	}
	noSandholdBilling(t, "the older node's offer", o.Line())
}

// TestPublicOfferLineStarter: a node with the Starter offer reads as the
// credits terms and the Starter limits, with none of the node's amounts.
func TestPublicOfferLineStarter(t *testing.T) {
	var o PublicOffer
	if err := json.Unmarshal([]byte(starterOfferJSON), &o); err != nil {
		t.Fatal(err)
	}
	want := CreditsTerms + " Starter limits: Sealed, 2 at a time, up to 1 vCPU and 2 GiB each, 30 minutes per sandbox, 20 a day, allow-list network." +
		" A sandbox that keeps its CPU above 80% for 10 minutes is slowed to 25%."
	if got := o.Line(); got != want {
		t.Fatalf("line %q, want %q", got, want)
	}
	o.BillingOff = true
	if got := o.Line(); !strings.HasPrefix(got, "This node does not bill") || !strings.Contains(got, "Starter limits: Sealed") {
		t.Fatalf("billing off %q", got)
	}
}

// TestPlanStarterLines: an account on Starter is told its limits and where
// to add a card (the Billing page); with a card on file, no card line.
func TestPlanStarterLines(t *testing.T) {
	var p Plan
	if err := json.Unmarshal([]byte(starterOfferJSON), &p); err != nil {
		t.Fatal(err)
	}
	until := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	p.Grant, p.GrantUntil, p.Card, p.AddCardURL = GrantStarter, &until, "none", "https://node.example/app/#/billing"
	if got, want := p.LimitsLine(), "Starter limits: Sealed, 2 at a time, up to 1 vCPU and 2 GiB each, "+
		"30 minutes per sandbox, 20 a day, allow-list network. A sandbox that keeps its CPU above 80% for 10 minutes is slowed to 25%."; got != want {
		t.Fatalf("starter limits %q, want %q", got, want)
	}
	if got, want := p.CardLine(), "Add a card any time on the Billing page for $80 of credit in all: "+CreditsBillingPage+"."; got != want {
		t.Fatalf("starter card line %q, want %q", got, want)
	}
	for _, l := range []string{p.CardLine(), p.LimitsLine(), p.GrantLine()} {
		noSandholdBilling(t, "a Starter line", l)
		if strings.Contains(l, "node.example") {
			t.Fatalf("a line names the node's billing page: %q", l)
		}
	}
	p.CardNeeded, p.Card, p.CardCheckError = true, "failed", "declined"
	if got := p.CardLine(); !strings.HasPrefix(got, "The last card was declined. Add another on the Billing page") {
		t.Fatalf("failed card %q", got)
	}
	p.Grant, p.Card, p.CardNeeded = GrantVerified, "checked", false
	if got := p.CardLine(); got != "" {
		t.Fatalf("a card on file still has a card line: %q", got)
	}
	if got := p.GrantLine(); got != "Your account has a card on file." {
		t.Fatalf("verified grant %q", got)
	}
	if got, want := p.LimitsLine(), "With a card on file: Shared, Shielded, Sealed and Vault, 4 at a time, up to 2 vCPU and 4 GiB each, "+
		"2 hours per sandbox, you add the domains you need to the allow list."; got != want {
		t.Fatalf("verified limits %q, want %q", got, want)
	}
}

// TestPlanOlderNodeLimits: an older node's free-use limits are named.
func TestPlanOlderNodeLimits(t *testing.T) {
	p := Plan{FreeLimits: &FreeLimits{MaxRunMinutes: 30, CPU: "2", Memory: "4Gi", Disk: "10Gi", AtOnce: 2, PerDay: 20}}
	if got, want := p.LimitsLine(), "Free use: each sandbox up to 30 min, 2 vCPU, 4 GiB memory, 10 GiB disk, 2 at a time, 20 a day."; got != want {
		t.Fatalf("limits %q, want %q", got, want)
	}
	var none *Plan
	if none.LimitsLine() != "" || none.CardLine() != "" || none.GrantLine() != "" || none.ChargesLine() != CreditsTerms {
		t.Fatal("a nil plan says something")
	}
}

// TestPlanRefusalStarterCodes: the Starter offer's refusals are the plan's,
// and each has a credits line.
func TestPlanRefusalStarterCodes(t *testing.T) {
	for _, code := range []string{CodeStarterEnded, CodeVaultNeedsCard, CodeCardRequired, CodeFreeMonthEnded, CodeCreditUsedUp, CodeBalanceEmpty, CodeTopUpFailed, CodeFreeSandboxesUsed} {
		if _, ok := PlanRefusal(&APIError{Status: 402, Code: code}); !ok {
			t.Fatalf("%s is not a plan refusal", code)
		}
		l := CreditsRefusalLine(code)
		if l == "" {
			t.Fatalf("%s has no credits line", code)
		}
		noSandholdBilling(t, code, l)
	}
	if _, ok := PlanRefusal(&APIError{Status: 402, Code: "other"}); ok {
		t.Fatal("an unknown code is a plan refusal")
	}
}
