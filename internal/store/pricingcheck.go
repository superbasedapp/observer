package store

import (
	"context"
	"fmt"
	"time"
)

// The last price check per source (agent migration 272, lane L-495 part 5).
//
// pricing_feed_cache and org_pricing_cache change only when a verified body
// lands, so neither says when this machine last ASKED for prices: a 304, an
// unreachable server or a refused body leaves them as they were. This seam
// records each check so a surface can say "checked <when>" and warn when the
// last good check is old or the source refuses.
//
// ONE WRITER, RecordPricingCheck, fed from two paths (the public price list's
// sync ladder and the daemon's org pricing sink), one row per source - the
// "one owner, two feed paths" shape, each path owning its own row.
//
// NODE-LOCAL by table name: pricing_source_checks is in the forbidden set
// walked by tests/invariant/privacy_test.go; this file is the only place the
// table name appears in internal/store.

// pricingSourceChecksTable names the table for the identity clear's coverage
// column (identitydocs.go), so the literal stays in this file.
const pricingSourceChecksTable = "pricing_source_checks"

// Price check sources: the two places a machine can take its prices from.
const (
	PricingCheckSourcePriceList    = "price_list"
	PricingCheckSourceOrganization = "organization"
)

// Price check outcomes.
const (
	// PricingCheckOK: a verified body arrived, or the source said nothing
	// changed (a 304).
	PricingCheckOK = "ok"
	// PricingCheckFailed: the source did not answer.
	PricingCheckFailed = "failed"
	// PricingCheckRefused: the source answered with something this machine
	// would not apply (an unverifiable or replayed body, a refused credential).
	PricingCheckRefused = "refused"
)

// PricingCheck is the last check of one source.
type PricingCheck struct {
	// Source is PricingCheckSourcePriceList or PricingCheckSourceOrganization.
	Source string
	// CheckedAt is the last check, whatever its outcome; zero = never.
	CheckedAt time.Time
	// Outcome is one of the PricingCheck* outcomes; "" = never checked.
	Outcome string
	// Reason is the plain-English reason of a failed or refused check.
	Reason string
	// GoodAt is the last ok check; zero = none yet.
	GoodAt time.Time
}

// RecordPricingCheck records one check of source at `at`. An ok outcome moves
// good_at too and clears the reason; a failed or refused one keeps the last
// good_at, so "has not answered since <good_at>" stays true across failures.
func (s *Store) RecordPricingCheck(ctx context.Context, source, outcome, reason string, at time.Time) error {
	switch source {
	case PricingCheckSourcePriceList, PricingCheckSourceOrganization:
	default:
		return fmt.Errorf("store.RecordPricingCheck: unknown source %q", source)
	}
	switch outcome {
	case PricingCheckOK:
		reason = ""
	case PricingCheckFailed, PricingCheckRefused:
	default:
		return fmt.Errorf("store.RecordPricingCheck: unknown outcome %q", outcome)
	}
	stamp := at.UTC().Format(time.RFC3339)
	good := ""
	if outcome == PricingCheckOK {
		good = stamp
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO pricing_source_checks (source, checked_at, outcome, reason, good_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (source) DO UPDATE SET
			checked_at = excluded.checked_at,
			outcome    = excluded.outcome,
			reason     = excluded.reason,
			good_at    = CASE WHEN excluded.good_at <> '' THEN excluded.good_at ELSE pricing_source_checks.good_at END`,
		source, stamp, outcome, reason, good)
	if err != nil {
		return fmt.Errorf("store.RecordPricingCheck: %w", err)
	}
	return nil
}

// forgetOrganizationPricingCheck deletes the organization source's last check,
// part of the IdentityDocPricing clear: a departed organization's outcome,
// reason and last good time do not describe the next organization's prices,
// nor any prices once the machine has left. The price list's row is the
// machine's own and stays.
func (s *Store) forgetOrganizationPricingCheck(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM pricing_source_checks WHERE source = ?`, PricingCheckSourceOrganization); err != nil {
		return fmt.Errorf("store.forgetOrganizationPricingCheck: %w", err)
	}
	return nil
}

// LoadPricingChecks returns the last check of every source that has one,
// keyed by source. A source never checked is absent.
func (s *Store) LoadPricingChecks(ctx context.Context) (map[string]PricingCheck, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source, checked_at, outcome, reason, good_at FROM pricing_source_checks`)
	if err != nil {
		return nil, fmt.Errorf("store.LoadPricingChecks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]PricingCheck{}
	for rows.Next() {
		var c PricingCheck
		var checked, good string
		if err := rows.Scan(&c.Source, &checked, &c.Outcome, &c.Reason, &good); err != nil {
			return nil, fmt.Errorf("store.LoadPricingChecks: %w", err)
		}
		c.CheckedAt, _ = time.Parse(time.RFC3339, checked)
		c.GoodAt, _ = time.Parse(time.RFC3339, good)
		out[c.Source] = c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store.LoadPricingChecks: %w", err)
	}
	return out, nil
}
