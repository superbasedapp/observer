package main

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/diag"
	"github.com/marmutapp/superbased-observer/internal/orgpricing"
	"github.com/marmutapp/superbased-observer/internal/pricingposture"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// pricingposture_wire.go is the ONE boundary that resolves this machine's
// pricing facts into internal/pricingposture (lane L-495 part 5). Every
// surface that says where prices come from reads machinePricingPosture:
// `observer pricing status`, `observer doctor`, `observer guard status`, the
// re-price card and the dashboard's Settings > Pricing card.
//
// It reads the PERSISTED documents through the same functions the cost
// engine's loader composes from (enrolledOrgRows, feedOrgRows), so what it says
// is in use is what the engine prices with, in this process or the daemon's.

// machinePricingPosture describes where this machine's prices come from now.
func machinePricingPosture(ctx context.Context, cfg config.Config, database *sql.DB) pricingposture.Posture {
	return pricingposture.Describe(machinePricingPostureInput(ctx, cfg, database, time.Now().UTC()))
}

// machinePricingPostureInput gathers the facts. Every read is fail-soft: a fact
// that cannot be read is absent, and the posture says what it can.
func machinePricingPostureInput(ctx context.Context, cfg config.Config, database *sql.DB, now time.Time) pricingposture.Input {
	in := pricingposture.Input{
		Now:       now,
		AutoCheck: cfg.Pricing.Feed.Enabled && cfg.Pricing.Feed.Auto,
		CanFetch:  priceListFetchable,
	}
	if database == nil {
		return in
	}
	st := store.New(database)
	enr, err := st.LoadEnrolment(ctx)
	if err != nil {
		// The cost engine applies neither source when the enrolment cannot be
		// read (orgPricingLoader); say the same.
		in.EnrolmentUnknown = true
		return in
	}
	in.Enrolled, in.Managed = enr != nil, enr.IsManaged()
	if in.Enrolled {
		in.FromOrg, in.Authoritative = orgpricing.Mode(cfg.Guard.Budget, budgetEnforcementGranted(ctx, cfg, database, slog.Default()))
	}
	in.PriceListApplies = orgpricing.FeedApplies(orgpricing.FeedNode{Enrolled: in.Enrolled, Managed: in.Managed, FromOrg: in.FromOrg})

	checks, _ := st.LoadPricingChecks(ctx)
	in.PriceListCheck = postureCheck(checks[store.PricingCheckSourcePriceList])
	in.OrganizationCheck = postureCheck(checks[store.PricingCheckSourceOrganization])

	if in.Enrolled && in.FromOrg {
		in.Organization = postureOrganization(ctx, st)
	}
	if in.PriceListApplies {
		if rows, ok := feedOrgRows(ctx, st, nil); ok {
			cache, _ := st.LoadPricingFeed(ctx)
			in.PriceList = pricingposture.PriceList{Have: true, Version: rows.Version, Models: len(rows.Rows), ChangedAt: cache.FetchedAt}
		}
	}
	return in
}

// postureOrganization reads the organization list this machine holds and
// whether the cost engine uses it (enrolledOrgRows).
func postureOrganization(ctx context.Context, st *store.Store) pricingposture.Organization {
	cached, err := st.LoadOrgPricing(ctx)
	if err != nil {
		return pricingposture.Organization{Unusable: "the stored organization price list could not be read"}
	}
	if !cached.Have {
		return pricingposture.Organization{}
	}
	if _, ok := enrolledOrgRows(ctx, st, false, nil); !ok {
		return pricingposture.Organization{Unusable: "the stored organization price list belongs to a different or unverifiable enrolment; " +
			"it is replaced at the next check"}
	}
	return pricingposture.Organization{
		Have:            true,
		Version:         cached.Body.Version,
		Models:          len(cached.Body.Rows),
		ChangedAt:       cached.FetchedAt,
		FromListVersion: cached.Document.PriceListVersion,
	}
}

func postureCheck(c store.PricingCheck) pricingposture.Check {
	return pricingposture.Check{CheckedAt: c.CheckedAt, Outcome: c.Outcome, Reason: c.Reason, GoodAt: c.GoodAt}
}

// printPricingPosture writes the posture as label/value lines for a tabwriter:
// where prices come from, any warning with its next step, and who wins.
func printPricingPosture(w io.Writer, p pricingposture.Posture) {
	fmt.Fprintf(w, "Prices from\t%s\n", p.Line)
	if p.Warning != "" {
		fmt.Fprintf(w, "  warning\t%s\n", p.Warning)
		fmt.Fprintf(w, "  next step\t%s\n", p.NextStep)
	}
	fmt.Fprintf(w, "  your prices\t%s\n", p.YourPrices)
}

// pricingDoctorCheck is `observer doctor`'s pricing line: where prices come
// from, and a warning with the next step when that answer has gone stale or the
// source refuses. A stale price source is a warning, never a failure: costs
// are still computed, from the prices the machine holds.
func pricingDoctorCheck(ctx context.Context, cfg config.Config, database *sql.DB) diag.Check {
	p := machinePricingPosture(ctx, cfg, database)
	c := diag.Check{Name: "pricing.source", Status: diag.StatusOK, Message: p.Line, Details: []string{p.YourPrices}}
	if p.Warning != "" {
		c.Status = diag.StatusWarn
		c.Details = append([]string{p.Warning, "next step: " + p.NextStep}, c.Details...)
	}
	return c
}

// dashboardPricing is the dashboard's PricingService: the posture from the one
// boundary above and the one price-list check `observer pricing sync` runs.
type dashboardPricing struct {
	cfg      config.Config
	database *sql.DB
}

// Posture implements dashboard.PricingService.
func (d dashboardPricing) Posture(ctx context.Context) pricingposture.Posture {
	return machinePricingPosture(ctx, d.cfg, d.database)
}

// CheckNow implements dashboard.PricingService.
func (d dashboardPricing) CheckNow(ctx context.Context) (string, error) {
	return pricingCheckNow(ctx, d.cfg, d.database)
}
