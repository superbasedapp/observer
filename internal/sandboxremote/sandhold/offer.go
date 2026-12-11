package sandhold

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// offer.go reads where a SandHold account stands (GET /v1/offer, any key of
// the account) and what a node offers before an account exists (GET
// /app/api/signup, no key), and words them for Observer.
//
// Single billing (operator ruling 2026-12-07, docs/credits-billing.md): a
// SandHold sandbox is paid from the person's SuperBased usage credits, never
// from a SandHold plan of its own, and there is one bill, SuperBased's. So
// the node's money fields (its credit amounts, its card check, its prepaid
// balance and auto top-up, its add-card page) are parsed, so the contract
// vectors stay tests of this client, but never shown: every word about
// price, credit or a card is CreditsTerms and the Billing page. What the
// node's grant limits a sandbox to (tiers, size, run time, how many) is not
// money and is shown as the node sent it.

// CreditsBillingPage is where a person adds a card and sees the credit left
// (the cloud portal's Billing page, "Usage credits").
const CreditsBillingPage = "https://cloud.superbased.app/portal/billing" //nolint:gosec // G101: a public page address, not a credential

// CreditsTerms is the one sentence on what a SandHold sandbox costs.
const CreditsTerms = "SandHold sandboxes are paid from your SuperBased usage credits: $10 of credit with no card, $80 in all once a card is on file, then pay-as-you-go, billed monthly up to your spend cap. There is one bill, SuperBased's; SandHold sends none of its own."

// The refusal codes of the node's create gate when an account's credit or
// card stands in the way.
const (
	// CodeStarterEnded: the Starter credit ended and no card is on file.
	CodeStarterEnded = "starter_ended"
	// CodeVaultNeedsCard: Vault was asked for without a card on file.
	CodeVaultNeedsCard = "vault_needs_card"
	// CodeCardRequired: a node older than the Starter offer refused a
	// sandbox until a card is added.
	CodeCardRequired = "card_required"
	// CodeFreeMonthEnded: an older node's free days are over and no card
	// is on file.
	CodeFreeMonthEnded = "free_month_ended"
	// CodeCreditUsedUp: the free credit is used up and no card is on file.
	CodeCreditUsedUp = "credit_used_up"
	// CodeBalanceEmpty: the credit is used up.
	CodeBalanceEmpty = "balance_empty"
	// CodeTopUpFailed: the card was declined.
	CodeTopUpFailed = "top_up_failed"
	// CodeFreeSandboxesUsed: on an older node with billing off, the
	// account started all its free sandboxes.
	CodeFreeSandboxesUsed = "free_sandboxes_used"
)

// PlanRefusal reports whether a refusal is about the account's credit or
// card, which only the person (or the node's operator) can fix.
func PlanRefusal(err error) (*APIError, bool) {
	var ae *APIError
	if !errors.As(err, &ae) {
		return nil, false
	}
	switch ae.Code {
	case CodeStarterEnded, CodeVaultNeedsCard, CodeCardRequired, CodeFreeMonthEnded, CodeCreditUsedUp, CodeBalanceEmpty, CodeTopUpFailed, CodeFreeSandboxesUsed:
		return ae, true
	}
	return nil, false
}

// CreditsRefusalLine is what Observer says for a plan refusal: the credits
// fix, never the node's own billing page or prices.
func CreditsRefusalLine(code string) string {
	switch code {
	case CodeVaultNeedsCard:
		return "Vault needs a card on file. Add one on the Billing page: " + CreditsBillingPage + "."
	case CodeTopUpFailed:
		return "The card on file was declined. Update it on the Billing page: " + CreditsBillingPage + "."
	case CodeFreeSandboxesUsed:
		return "This node's free sandboxes are used up; its operator can lift the limit."
	}
	return "Your usage credit is used up or needs a card. Add one on the Billing page: " + CreditsBillingPage + "."
}

// OrgBillingLine is what an org connection shows instead of the usage
// credits: a member reaching the organization's SandHold node through
// Agent Access uses the organization's account, never their own credits,
// so no personal card, credit or Billing page is offered.
const OrgBillingLine = "Your organization's SandHold use is billed to your organization, never to your own usage credits."

// OrgRefusalLine is CreditsRefusalLine for an org connection: the fix is
// the organization's, never a personal card.
func OrgRefusalLine(code string) string {
	if code == CodeFreeSandboxesUsed {
		return "This node's free sandboxes are used up; its operator can lift the limit."
	}
	return "The SandHold node refused this for your organization's account; ask your organization's admin."
}

// OrgChargesLine is ChargesLine for an org connection: what a node that
// does not bill says, else OrgBillingLine. Never the usage-credits terms.
func (p *Plan) OrgChargesLine() string {
	switch {
	case p != nil && p.BillingOff:
		return "This node does not bill: it keeps your organization's accounts on its free limits."
	case p != nil && p.Charges == ChargesDummy:
		return "This node only simulates charges for now."
	}
	return OrgBillingLine
}

// FreeLimits are the limits a node puts on free use: each sandbox's run
// time and size, how many at once, a day and (billing off) in all.
type FreeLimits struct {
	Kind          string `json:"kind"`
	MaxRunMinutes int    `json:"maxRunMinutes"`
	CPU           string `json:"cpu"`
	Memory        string `json:"memory"`
	Disk          string `json:"disk"`
	Network       string `json:"network"`
	AtOnce        int    `json:"atOnce"`
	PerDay        int    `json:"perDay"`
	Total         int    `json:"total,omitempty"`
}

// FreeGrant is one of the node's grants: Starter (no card) or Verified
// (a card on file). CreditUSD and Days are parsed and never shown.
type FreeGrant struct {
	// Kind is "starter" or "verified".
	Kind      string  `json:"kind"`
	CreditUSD float64 `json:"creditUsd"`
	Days      int     `json:"days"`
	// Tiers are the isolation tiers it may use ("shared", "shielded",
	// "sealed", "vault").
	Tiers []string `json:"tiers,omitempty"`
	// Network is "allowlist" (package sources and model APIs) or
	// "per_domain" (the person adds domains to the allow list).
	Network       string `json:"network,omitempty"`
	MaxRunMinutes int    `json:"maxRunMinutes,omitempty"`
	CPU           string `json:"cpu,omitempty"`
	Memory        string `json:"memory,omitempty"`
	Disk          string `json:"disk,omitempty"`
	AtOnce        int    `json:"atOnce,omitempty"`
	PerDay        int    `json:"perDay,omitempty"`
	// CPUThrottle slows a sandbox that stays busy (Starter only).
	CPUThrottle *CPUThrottle `json:"cpuThrottle,omitempty"`
}

// CPUThrottle: a sandbox whose CPU stays above AbovePercent for
// AfterMinutes is slowed to ToPercent.
type CPUThrottle struct {
	AbovePercent int `json:"abovePercent"`
	AfterMinutes int `json:"afterMinutes"`
	ToPercent    int `json:"toPercent"`
}

// The grant an account is on (Plan.Grant).
const (
	GrantStarter  = "starter"
	GrantVerified = "verified"
)

// plainGrant makes a grant's words from the node plain lines.
func plainGrant(g *FreeGrant) {
	if g == nil {
		return
	}
	g.Kind, g.Network = PlainLine(g.Kind), PlainLine(g.Network)
	g.CPU, g.Memory, g.Disk = PlainLine(g.CPU), PlainLine(g.Memory), PlainLine(g.Disk)
	for i, t := range g.Tiers {
		g.Tiers[i] = PlainLine(t)
	}
}

// HasTier reports whether the grant may use tier.
func (g *FreeGrant) HasTier(tier string) bool {
	if g == nil {
		return false
	}
	for _, t := range g.Tiers {
		if strings.EqualFold(t, tier) {
			return true
		}
	}
	return false
}

// sizeText is "1 vCPU and 2 GiB" from a grant's cpu and memory.
func sizeText(cpu, memory string) string {
	var parts []string
	if cpu != "" {
		parts = append(parts, cpu+" vCPU")
	}
	if memory != "" {
		parts = append(parts, strings.Replace(memory, "Gi", " GiB", 1))
	}
	return strings.Join(parts, " and ")
}

// tierList is "Sealed", or "Shared, Shielded and Sealed".
func tierList(tiers []string) string {
	names := make([]string, 0, len(tiers))
	for _, t := range tiers {
		names = append(names, TierTitle(t))
	}
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// runTimeText is "30 minutes" or "2 hours".
func runTimeText(minutes int) string {
	if minutes >= 60 && minutes%60 == 0 {
		if minutes == 60 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", minutes/60)
	}
	return fmt.Sprintf("%d minutes", minutes)
}

// Line is what the grant limits a sandbox to, in the copy's order: tiers,
// at once, size, per-sandbox time, per day, network, then the CPU
// slow-down. It never names the grant's credit or days: those are the
// usage credits' (CreditsTerms).
func (g *FreeGrant) Line() string {
	if g == nil {
		return ""
	}
	name := "Starter limits"
	if g.Kind == GrantVerified {
		name = "With a card on file"
	}
	var parts []string
	if t := tierList(g.Tiers); t != "" {
		parts = append(parts, t)
	}
	if g.AtOnce > 0 {
		parts = append(parts, fmt.Sprintf("%d at a time", g.AtOnce))
	}
	if z := sizeText(g.CPU, g.Memory); z != "" {
		parts = append(parts, "up to "+z+" each")
	}
	if g.MaxRunMinutes > 0 {
		parts = append(parts, runTimeText(g.MaxRunMinutes)+" per sandbox")
	}
	if g.PerDay > 0 {
		parts = append(parts, fmt.Sprintf("%d a day", g.PerDay))
	}
	switch g.Network {
	case "allowlist":
		parts = append(parts, "allow-list network")
	case "per_domain":
		parts = append(parts, "you add the domains you need to the allow list")
	}
	if len(parts) == 0 {
		return ""
	}
	s := name + ": " + strings.Join(parts, ", ") + "."
	if c := g.CPUThrottle; c != nil && c.AbovePercent > 0 && c.AfterMinutes > 0 {
		s += fmt.Sprintf(" A sandbox that keeps its CPU above %d%% for %d minutes is slowed to %d%%.", c.AbovePercent, c.AfterMinutes, c.ToPercent)
	}
	return s
}

// PublicOffer is the offer as a node sets it, before an account exists.
// Its money fields are parsed and never shown (see the file comment).
type PublicOffer struct {
	Starter       *FreeGrant  `json:"starter,omitempty"`
	Verified      *FreeGrant  `json:"verified,omitempty"`
	FreeDays      int         `json:"freeDays"`
	AllowanceUSD  float64     `json:"allowanceUsd"`
	CardSkips     int         `json:"cardSkips"`
	CardCheckUSD  float64     `json:"cardCheckUsd"`
	BillingOff    bool        `json:"billingOff"`
	FreeSandboxes int         `json:"freeSandboxes,omitempty"`
	FreeLimits    *FreeLimits `json:"freeLimits,omitempty"`
	TopUpUSD      float64     `json:"topUpUsd,omitempty"`
	TopUpBelowUSD float64     `json:"topUpBelowUsd,omitempty"`
	// Expect is the node's own words on what to expect. It talks about
	// SandHold's card check and top-ups, so it is never shown.
	Expect string `json:"expect,omitempty"`
	// Charges is ChargesDummy while the node only simulates charges (no
	// card asked for, none charged); "" when it charges for real.
	Charges string `json:"charges,omitempty"`
}

// ChargesDummy is a node's charges field while it only simulates charges.
const ChargesDummy = "dummy"

// Line is the offer in Observer's words: the usage-credits terms, or what
// a node that does not bill says instead, then the Starter limits when the
// node sent them ("" for a nil offer).
func (o *PublicOffer) Line() string {
	if o == nil {
		return ""
	}
	s := chargesLine(o.BillingOff, o.Charges)
	if l := o.Starter.Line(); l != "" {
		s += " " + l
	} else if l := o.FreeLimits.line(); l != "" {
		s += " " + l
	}
	return s
}

// chargesLine is CreditsTerms, or on a node that does not bill (billing
// off, or charges only simulated) that nothing is drawn from the credits.
func chargesLine(billingOff bool, charges string) string {
	switch {
	case billingOff:
		return "This node does not bill: its sandboxes draw nothing from your usage credits, and it keeps every account on its free limits."
	case charges == ChargesDummy:
		return "This node only simulates charges for now: its sandboxes draw nothing from your usage credits."
	}
	return CreditsTerms
}

// SignupInfo is GET /app/api/signup: whether the node takes sign-ups and
// its offer.
type SignupInfo struct {
	SelfServe      bool         `json:"selfServe"`
	SignupClosed   bool         `json:"signupClosed"`
	InviteAccepted bool         `json:"inviteAccepted"`
	ClosedReason   string       `json:"closedReason"`
	Offer          *PublicOffer `json:"offer"`
}

// Signup reads the node's sign-up page facts (no key). A node without
// self-serve sign-up answers 404: nil and no error.
func (c *Client) Signup(ctx context.Context) (*SignupInfo, error) {
	var out SignupInfo
	err := c.Do(ctx, http.MethodGet, "/app/api/signup", nil, &out)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out.ClosedReason = PlainLine(out.ClosedReason)
	if out.Offer != nil {
		out.Offer.Expect, out.Offer.Charges = PlainLine(out.Offer.Expect), PlainLine(out.Offer.Charges)
		plainGrant(out.Offer.Starter)
		plainGrant(out.Offer.Verified)
		plainLimits(out.Offer.FreeLimits)
	}
	return &out, nil
}

// Plan is where a self-serve account stands (GET /v1/offer). Grant,
// GrantUntil, Starter and Verified come from a node with the Starter offer;
// an older node sends only the fields after them. The money fields are
// parsed and never shown (see the file comment).
type Plan struct {
	// Grant is the grant the account is on: GrantStarter, GrantVerified,
	// or "" (none: paying, or an older node).
	Grant            string     `json:"grant,omitempty"`
	GrantUntil       *time.Time `json:"grantUntil,omitempty"`
	Starter          *FreeGrant `json:"starter,omitempty"`
	Verified         *FreeGrant `json:"verified,omitempty"`
	FreeDays         int        `json:"freeDays"`
	FreeUntil        *time.Time `json:"freeUntil,omitempty"`
	InFreeMonth      bool       `json:"inFreeMonth"`
	DaysLeft         int        `json:"daysLeft"`
	AllowanceUSD     float64    `json:"allowanceUsd"`
	AllowanceUsedUSD float64    `json:"allowanceUsedUsd"`
	CardGate         bool       `json:"cardGate"`
	CardSkips        int        `json:"cardSkips"`
	SandboxesCreated int        `json:"sandboxesCreated"`
	SkipsLeft        int        `json:"skipsLeft"`
	CardNeeded       bool       `json:"cardNeeded"`
	// Card is none, checked, unchecked or failed.
	Card           string  `json:"card"`
	CardCheckUSD   float64 `json:"cardCheckUsd"`
	CardCheckError string  `json:"cardCheckError,omitempty"`
	// AddCardURL is the node's own billing page. Never shown: a card is
	// added on CreditsBillingPage.
	AddCardURL string `json:"addCardUrl"`
	// Summary is the node's one line on the account. It names SandHold's
	// own prices, so it is never shown.
	Summary string `json:"summary"`
	// Expect is the node's words on what to expect; never shown.
	Expect            string      `json:"expect,omitempty"`
	BillingOff        bool        `json:"billingOff"`
	FreeSandboxes     int         `json:"freeSandboxes,omitempty"`
	FreeSandboxesLeft int         `json:"freeSandboxesLeft,omitempty"`
	FreeUse           bool        `json:"freeUse,omitempty"`
	FreeLimits        *FreeLimits `json:"freeLimits,omitempty"`
	AutoTopUp         *AutoTopUp  `json:"autoTopUp,omitempty"`
	BalanceUSD        float64     `json:"balanceUsd"`
	// Charges is ChargesDummy while the node only simulates charges.
	Charges string `json:"charges,omitempty"`
	// CheckedAt is when Observer read it (not the node's).
	CheckedAt time.Time `json:"checkedAt,omitzero"`
}

// AutoTopUp is the node's auto top-up record; parsed, never shown.
type AutoTopUp struct {
	Enabled   bool    `json:"enabled"`
	AmountUSD float64 `json:"amountUsd"`
	BelowUSD  float64 `json:"belowUsd"`
	MinUSD    float64 `json:"minUsd,omitempty"`
	MaxUSD    float64 `json:"maxUsd,omitempty"`
}

// Offer reads the account's plan; nil and no error for an org without
// one (404 no_offer, or a node older than the offer).
func (c *Client) Offer(ctx context.Context) (*Plan, error) {
	var p Plan
	err := c.Do(ctx, http.MethodGet, "/v1/offer", nil, &p)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.Card, p.CardCheckError, p.Summary = PlainLine(p.Card), PlainLine(p.CardCheckError), PlainLine(p.Summary)
	p.AddCardURL, p.Expect = PlainLine(p.AddCardURL), PlainLine(p.Expect)
	p.Grant, p.Charges = PlainLine(p.Grant), PlainLine(p.Charges)
	plainGrant(p.Starter)
	plainGrant(p.Verified)
	plainLimits(p.FreeLimits)
	return &p, nil
}

// plainLimits makes free limits' words from the node plain lines.
func plainLimits(l *FreeLimits) {
	if l == nil {
		return
	}
	l.Kind, l.Network = PlainLine(l.Kind), PlainLine(l.Network)
	l.CPU, l.Memory, l.Disk = PlainLine(l.CPU), PlainLine(l.Memory), PlainLine(l.Disk)
}

// ChargesLine is CreditsTerms, or what a node that does not bill says
// instead.
func (p *Plan) ChargesLine() string {
	if p == nil {
		return CreditsTerms
	}
	return chargesLine(p.BillingOff, p.Charges)
}

// CardLine says what the person may do about a card, always on the
// Billing page, or "" when nothing is needed (a card on file, a node that
// does not bill, or one without a card gate).
func (p *Plan) CardLine() string {
	if p == nil || p.BillingOff || p.Charges == ChargesDummy || p.Card == "checked" || p.Grant == GrantVerified {
		return ""
	}
	starter := p.Grant != "" || p.Starter != nil || p.Verified != nil
	switch {
	case p.CardNeeded && p.Card == "failed":
		return "The last card was declined. Add another on the Billing page to start more sandboxes: " + CreditsBillingPage + "."
	case p.CardNeeded:
		return "Your free credit has ended. Add a card on the Billing page to keep going: " + CreditsBillingPage + "."
	case starter || p.CardGate:
		return "Add a card any time on the Billing page for $80 of credit in all: " + CreditsBillingPage + "."
	}
	return ""
}

// GrantLine names the grant the account is on, in credits words ("" when
// the node named none).
func (p *Plan) GrantLine() string {
	if p == nil || p.BillingOff || p.Charges == ChargesDummy {
		return ""
	}
	switch p.Grant {
	case GrantStarter:
		return "Your account is on the Starter credit (no card on file)."
	case GrantVerified:
		return "Your account has a card on file."
	}
	return ""
}

// LimitsLine names the limits of the grant the account is on (Starter or
// with a card), else the limits an older node put on free use
// (freeLimits); "" when the node sent neither. No money in it.
func (p *Plan) LimitsLine() string {
	if p == nil {
		return ""
	}
	switch {
	case p.Grant == GrantStarter && p.Starter != nil:
		return p.Starter.Line()
	case p.Grant == GrantVerified && p.Verified != nil:
		return p.Verified.Line()
	case p.Grant == "" && p.BillingOff && p.Starter != nil:
		return p.Starter.Line()
	}
	return p.FreeLimits.line()
}

// line is an older node's free-use limits ("" when none).
func (l *FreeLimits) line() string {
	if l == nil || l.MaxRunMinutes <= 0 {
		return ""
	}
	parts := []string{fmt.Sprintf("each sandbox up to %d min", l.MaxRunMinutes)}
	if l.CPU != "" {
		parts = append(parts, l.CPU+" vCPU")
	}
	if l.Memory != "" {
		parts = append(parts, strings.Replace(l.Memory, "Gi", " GiB", 1)+" memory")
	}
	if l.Disk != "" {
		parts = append(parts, strings.Replace(l.Disk, "Gi", " GiB", 1)+" disk")
	}
	if l.AtOnce > 0 {
		parts = append(parts, fmt.Sprintf("%d at a time", l.AtOnce))
	}
	if l.PerDay > 0 {
		parts = append(parts, fmt.Sprintf("%d a day", l.PerDay))
	}
	if l.Total > 0 {
		parts = append(parts, fmt.Sprintf("%d in all", l.Total))
	}
	return "Free use: " + strings.Join(parts, ", ") + "."
}
