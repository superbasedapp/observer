-- 272: the last price check per source (lane L-495, part 5: never silently
-- stale).
--
-- A machine prices from ONE source: the public price list (pricing_feed_cache,
-- migration 113) or its organization's signed list (org_pricing_cache,
-- migration 106). Both caches change only when a verified body lands, so
-- neither says when this machine last ASKED - a 304, an unreachable server or
-- a refused body leaves them exactly as they were. This table records that,
-- so the dashboard, `observer pricing status` and `observer doctor` can say
-- "checked <when>" and warn when the last good check is more than three days
-- old or the source refuses.
--
--   source     'price_list' or 'organization'; one row each.
--   checked_at RFC3339 UTC of the last check, whatever its outcome.
--   outcome    'ok' (a verified body or an unchanged 304), 'failed' (the
--              source did not answer) or 'refused' (it answered with
--              something this machine would not apply).
--   reason     a plain-English reason for the last failed or refused check,
--              '' when the outcome is ok. Never a URL, header or body.
--   good_at    RFC3339 UTC of the last ok check; '' until the first.
--
-- NODE-LOCAL: no wire column and no server pair (tests/invariant
-- privacy_test.go names the table so orgpush.go can never select it). The one
-- store seam is internal/store/pricingcheck.go.

CREATE TABLE IF NOT EXISTS pricing_source_checks (
    source     TEXT PRIMARY KEY CHECK (source IN ('price_list', 'organization')),
    checked_at TEXT NOT NULL DEFAULT '',
    outcome    TEXT NOT NULL DEFAULT '' CHECK (outcome IN ('', 'ok', 'failed', 'refused')),
    reason     TEXT NOT NULL DEFAULT '',
    good_at    TEXT NOT NULL DEFAULT ''
);
