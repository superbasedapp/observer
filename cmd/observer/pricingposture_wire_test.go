//go:build !sbo_omit_egress_pricing_feed

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/diag"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/orgpricing"
	"github.com/marmutapp/superbased-observer/internal/pricingfeedgate"
	"github.com/marmutapp/superbased-observer/internal/pricingposture"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// enrolWithOrgList enrols st (managed or individual) and stores a verified,
// bound organization list v4 that names price list v15 beside its signature.
func enrolWithOrgList(t *testing.T, st *store.Store, managed bool) {
	t.Helper()
	ctx := context.Background()
	enr := store.Enrolment{
		OrgID: "org-1", OrgName: "Acme", OrgServerURL: "https://org.example",
		UserID: "u", UserEmail: "dev@example.com", BearerKeyID: "k",
	}
	if managed {
		enr.Tenancy = orgcontract.TenancyManaged
	}
	if err := st.WriteEnrolment(ctx, enr); err != nil {
		t.Fatalf("WriteEnrolment: %v", err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := st.UpsertOrgRoutingPolicy(ctx, store.OrgRoutingPolicyRow{
		Version: 1, Body: "[routing]\n", BodyHash: "hash", Signature: "sig",
		ServerPubkey: base64.StdEncoding.EncodeToString(pub), ReceivedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	doc, err := orgcontract.SignPricingPolicy(priv, "org-1", orgcontract.PricingPolicyBody{
		Version: 4, GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Rows: []orgcontract.PricingPolicyRow{
			{Model: "m-one", InputPerMTok: orgcontract.Rate(1), OutputPerMTok: orgcontract.Rate(2), Source: orgcontract.PricingRowSourceFeed},
			{Model: "m-two", InputPerMTok: orgcontract.Rate(3), OutputPerMTok: orgcontract.Rate(4), Source: "negotiated"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	doc.PriceListVersion = 15
	identity, active, err := orgclient.CurrentBudgetIdentity(ctx, st)
	if err != nil || !active {
		t.Fatalf("CurrentBudgetIdentity: %v %v", active, err)
	}
	if err := st.SaveOrgPricing(ctx, doc, orgcontract.PublicKeyPinHash(pub), orgcontract.PricingFetchVerified, identity); err != nil {
		t.Fatal(err)
	}
}

// TestMachinePricingPostureReadsTheStoredSources pins the boundary: each
// machine shape names the source the cost engine composes, the organization
// list carries the price-list version from beside its signature, and a check
// record older than three days warns.
func TestMachinePricingPostureReadsTheStoredSources(t *testing.T) {
	ctx := context.Background()
	fromOrg := func(on bool) config.Config {
		cfg := config.Default()
		cfg.Guard.Budget.FromOrg = on
		return cfg
	}
	keys, priv := feedTestKeys(t)
	syncList := func(t *testing.T, st *store.Store) {
		t.Helper()
		if _, err := runPricingSync(ctx, st, orgpricing.FeedNode{}, pricingfeedgate.Options{
			URL: "http://x", Keys: keys, Fetcher: &fakeFeedFetcher{env: signedFeed(t, priv, 5, 4)},
		}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("standalone with the price list", func(t *testing.T) {
		st, database := feedTestStore(t)
		syncList(t, st)
		p := machinePricingPosture(ctx, fromOrg(true), database)
		if p.Kind != pricingposture.KindPriceList || p.Version != 5 || !p.CanCheckNow || p.Warning != "" {
			t.Fatalf("posture = %+v", p)
		}
	})
	t.Run("enrolled, the organization's list from price list v15", func(t *testing.T) {
		st, database := feedTestStore(t)
		enrolWithOrgList(t, st, false)
		p := machinePricingPosture(ctx, fromOrg(true), database)
		if p.Kind != pricingposture.KindOrganization || p.Version != 4 || p.Models != 2 || p.FromListVersion != 15 || p.CanCheckNow {
			t.Fatalf("posture = %+v", p)
		}
		if !strings.Contains(p.Line, "from price list v15") {
			t.Fatalf("line = %q", p.Line)
		}
	})
	t.Run("an individual machine that declined its organization's prices", func(t *testing.T) {
		st, database := feedTestStore(t)
		enrolWithOrgList(t, st, false)
		syncList(t, st)
		p := machinePricingPosture(ctx, fromOrg(false), database)
		if p.Kind != pricingposture.KindPriceList || p.Checks != pricingposture.SourcePriceList {
			t.Fatalf("posture = %+v", p)
		}
	})
	t.Run("a managed machine with its organization's prices off", func(t *testing.T) {
		st, database := feedTestStore(t)
		enrolWithOrgList(t, st, true)
		p := machinePricingPosture(ctx, fromOrg(false), database)
		if p.Kind != pricingposture.KindBuiltIn || p.Checks != pricingposture.SourceNone || p.CanCheckNow {
			t.Fatalf("posture = %+v", p)
		}
	})
	t.Run("the organization stopped answering four days ago", func(t *testing.T) {
		st, database := feedTestStore(t)
		enrolWithOrgList(t, st, false)
		good := time.Now().UTC().Add(-4 * 24 * time.Hour)
		backdateOrgList(t, database, good)
		if err := st.RecordPricingCheck(ctx, store.PricingCheckSourceOrganization, store.PricingCheckOK, "", good); err != nil {
			t.Fatal(err)
		}
		if err := st.RecordPricingCheck(ctx, store.PricingCheckSourceOrganization, store.PricingCheckFailed, "did not answer", time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		p := machinePricingPosture(ctx, fromOrg(true), database)
		if !p.Stale || !strings.Contains(p.Warning, "Your organization's server has not answered since") {
			t.Fatalf("posture = %+v", p)
		}
		if c := pricingDoctorCheck(ctx, fromOrg(true), database); c.Status != diag.StatusWarn {
			t.Fatalf("doctor check = %+v, want a warning", c)
		}
	})
}

// backdateOrgList moves the stored organization list's arrival time back, as
// if it had arrived at at.
func backdateOrgList(t *testing.T, database *sql.DB, at time.Time) {
	t.Helper()
	if _, err := database.Exec(`UPDATE org_pricing_cache SET fetched_at = ?`, at.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
}
