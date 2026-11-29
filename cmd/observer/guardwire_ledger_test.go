package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/dbtemplate"
	"github.com/marmutapp/superbased-observer/internal/guard"
	"github.com/marmutapp/superbased-observer/internal/ledgerofrecord"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestBudgetLookupComposesGatewayFiguresUnmanaged is review D1 (W2M-38),
// through the REAL accounting lookup buildGuardForStore installs, on an
// individually enrolled node. This node advertises the ledger capability on
// every org-client fetch, so the server takes the other machines'
// gateway-routed turns out of the baselines it serves; a lookup that is not a
// managed hard admission (Managed=false: the soft and report admission, the
// watcher lane, BudgetWindowSpendNow, an individual node) must still read the
// gateway figures whenever its binding matches the persisted signed body, and
// the guard must compose them. It also pins review D2's wiring: the figure's
// max age and its tie come from the composition boundary's last publication
// for the same enrollment, and nothing else.
func TestBudgetLookupComposesGatewayFiguresUnmanaged(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	// The process guard keeps this database open for the process's life;
	// Windows cannot delete an open file.
	dbPath := filepath.Join(processLifetimeDBDir(t), "observer.db")
	database, err := dbtemplate.Open(ctx, db.Options{Path: dbPath})
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	st := store.New(database)

	const orgID, orgURL = "org-ledger-test", "https://org.example.test"
	if err := st.WriteEnrolment(ctx, store.Enrolment{
		OrgID: orgID, OrgName: "Ledger Test", OrgServerURL: orgURL,
		UserID: "ledger-member", Tenancy: orgcontract.TenancyIndividual,
	}); err != nil {
		t.Fatalf("WriteEnrolment: %v", err)
	}
	if _, err := st.BumpEnrolmentGeneration(ctx, orgclient.OrgKey(orgURL, orgID), false); err != nil {
		t.Fatalf("BumpEnrolmentGeneration: %v", err)
	}
	identity, active, err := orgclient.CurrentBudgetIdentity(ctx, st)
	if err != nil || !active || identity.Binding == "" {
		t.Fatalf("identity: active=%v err=%v binding=%q", active, err, identity.Binding)
	}

	now := time.Now().UTC()
	asOf := now.Truncate(time.Minute)
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	if asOf.Equal(dayStart) {
		t.Skip("the first minute of the UTC day leaves no room for a turn before the figure inside the day")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertOrgRoutingPolicy(ctx, store.OrgRoutingPolicyRow{
		Version: 1, Body: "{}", BodyHash: "fixture",
		ServerPubkey: base64.StdEncoding.EncodeToString(pub), ReceivedAt: now,
	}); err != nil {
		t.Fatalf("pin org signing key: %v", err)
	}
	body := orgcontract.BudgetPolicyBody{
		Version: 1, IssuedAt: now.Format(time.RFC3339),
		Caps: []orgcontract.BudgetPolicyCap{{
			Period: orgcontract.BudgetPolicyPeriodCalendarDay, Timezone: "UTC",
			CapUSD: 100, Enforcement: orgcontract.BudgetPolicyEnforcementSoft,
			GatewayLedger: true, GatewayCommittedUSDMicros: 6_000_000, GatewayCommittedTokens: 600,
			GatewayCommittedAsOf: asOf.Format(time.RFC3339),
		}},
	}
	doc, err := orgcontract.SignBudgetPolicy(priv, identity.OrgID, identity.UserID, body)
	if err != nil {
		t.Fatalf("SignBudgetPolicy: %v", err)
	}
	if err := st.SaveOrgBudget(ctx, doc, `"fixture"`, orgcontract.PublicKeyPinHash(pub), identity); err != nil {
		t.Fatalf("SaveOrgBudget: %v", err)
	}
	// One gateway-routed proxy turn today, before the figure's as-of: $3,
	// 150 tokens, already inside the gateway's $6.
	if _, err := database.ExecContext(ctx, `
		INSERT INTO api_turns(session_id, timestamp, provider, model, input_tokens, output_tokens, cost_usd, route, authority_source)
		VALUES ('s-gw', ?, 'anthropic', 'claude-test', 100, 50, 3.0, 'gateway', 'gateway')`,
		asOf.Add(-time.Second).Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert gateway turn: %v", err)
	}

	cfg := config.Default()
	cfg.Observer.DBPath = dbPath
	cfg.Guard.Budget.FromOrg = true
	g := buildGuardForStore(ctx, cfg, st, logger)
	if g == nil {
		t.Fatal("buildGuardForStore returned nil")
	}
	v, ok := processBudgetAccounting.Load(dbPath)
	if !ok {
		t.Fatal("no accounting lookup registered")
	}
	lookup := v.(guard.BudgetAccountingLookup)

	snap, ok := lookup("", guard.BudgetAccountingContext{BudgetBinding: identity.Binding})
	if !ok {
		t.Fatal("the unmanaged lookup failed")
	}
	gl := snap.GatewayLedger
	if !gl.Figures.Daily.GatewayLedger || gl.Figures.Daily.USDMicros != 6_000_000 {
		t.Fatalf("an unmanaged lookup read no gateway figure (review D1): %+v", gl)
	}
	if gl.DailyUSD != 3 || gl.DailyTokens != 150 || gl.DailyAfterUSD != 0 {
		t.Fatalf("gateway-recorded split = %+v, want $3 / 150 tokens, none after the figure", gl)
	}
	if gl.MaxAge != ledgerofrecord.GatewayFigureMaxAge(0) || !gl.BaselineAt.IsZero() {
		t.Fatalf("with no composition published: max age %v, baseline at %v; want the default and none", gl.MaxAge, gl.BaselineAt)
	}

	// The composition boundary's tie for THIS enrollment sets the cadence
	// and the tie; one for another enrollment is not applied.
	composed := now.Add(-time.Minute)
	publishBudgetLedgerTie(g, budgetLedgerTie{binding: identity.Binding, pushInterval: 10 * time.Minute, composedAt: composed})
	snap, _ = lookup("", guard.BudgetAccountingContext{BudgetBinding: identity.Binding})
	if snap.GatewayLedger.MaxAge != ledgerofrecord.GatewayFigureMaxAge(10*time.Minute) || !snap.GatewayLedger.BaselineAt.Equal(composed) {
		t.Fatalf("tied: max age %v, baseline at %v; want the 10m cadence's and %v",
			snap.GatewayLedger.MaxAge, snap.GatewayLedger.BaselineAt, composed)
	}
	publishBudgetLedgerTie(g, budgetLedgerTie{binding: "another-epoch", pushInterval: 10 * time.Minute, composedAt: composed})
	snap, _ = lookup("", guard.BudgetAccountingContext{BudgetBinding: identity.Binding})
	if snap.GatewayLedger.MaxAge != ledgerofrecord.GatewayFigureMaxAge(0) || !snap.GatewayLedger.BaselineAt.IsZero() {
		t.Fatalf("a tie for another enrollment was applied: %+v", snap.GatewayLedger)
	}

	// A lookup whose binding does not match the body, or that names none,
	// composes nothing.
	for _, binding := range []string{"another-epoch", ""} {
		snap, ok = lookup("", guard.BudgetAccountingContext{BudgetBinding: binding})
		if !ok || snap.GatewayLedger.Figures.Any() || snap.GatewayLedger.DailyUSD != 0 {
			t.Fatalf("binding %q: ledger %+v, want none", binding, snap.GatewayLedger)
		}
	}

	// End to end: the composition boundary applies the body, and the guard's
	// own non-managed reader (BudgetWindowSpendNow) composes the figure: the
	// node's $3 gateway turn is replaced by the gateway's $6.
	h := newOrgBudgetHandle(g, cfg.Guard.Budget, func() bool { return false }, st, logger)
	h.apply(orgclient.BudgetFetchOutcome{
		State: orgcontract.BudgetFetchOK, HaveBody: true, Body: body,
		Binding: identity.Binding, PushInterval: 120 * time.Second,
	})
	spend, ok := g.BudgetWindowSpendNow()
	if !ok {
		t.Fatal("BudgetWindowSpendNow failed")
	}
	if spend.DailyUSD != 6 || spend.DailyTokens != 600 {
		t.Fatalf("composed daily = $%v / %d tokens, want $6 / 600 (own $3 gateway turn replaced by the gateway's $6)",
			spend.DailyUSD, spend.DailyTokens)
	}
	if tie, ok := budgetLedgerTieFor(g); !ok || tie.binding != identity.Binding || tie.pushInterval != 120*time.Second || tie.composedAt.IsZero() {
		t.Fatalf("the composition boundary published tie %+v (%v), want this enrollment's at the 120s cadence", tie, ok)
	}
}
