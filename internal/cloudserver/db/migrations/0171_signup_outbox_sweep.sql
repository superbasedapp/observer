-- 0171_signup_outbox_sweep.sql - the sign-up record outbox's 90-day limit is
-- enforced for every account, not only at the account's next sign-in (fork
-- review CLD-4, v1.49.2 lane FORKFIX; ledger row V1492-FORKFIX-12).
--
-- step: contract
--
-- Contract only because migcheck treats every REVOKE as one (rule "revoke"),
-- as for 0140, 0151, 0152, 0155 and 0163: the step revokes PUBLIC on its own
-- new function, and gives a table the running release already has the shape
-- it already has, so nothing the running release uses changes.
--
-- WHY. signup_billing_outbox (fork step F002) holds a new account's sign-up
-- record for central billing, with its network prefix (an IPv4 /24 or an
-- IPv6 /48) and browser family, while SBCI_CENTRAL_BILLING_URL is set. The
-- sign-up page tells the person these are kept for 90 days. Until now a row
-- older than that was deleted only when its account signed in again
-- (store.PendingSignupRecord), so an account that never came back kept its
-- prefix for ever. sbci_sweep_signup_outbox deletes every row past 90 days,
-- across accounts; the serve process runs it hourly.
--
-- THE TABLE'S SHAPE. The fork track runs after the numbered steps, so on a
-- fresh store F002 has not created the table when this step runs. This step
-- therefore gives the table F002's exact shape, row-level security, policy
-- and grants (CREATE TABLE IF NOT EXISTS: on a store F002 already ran, the
-- table is left as it is), and F002 is then a no-op on it, as the fork-track
-- rule asks (docs/migration-numbering.md "Fork-owned migration tracks"; the
-- org lineage's 0699 took sandbox_nodes over from its fork step the same
-- way). sbci_defs, which owns the sweeper and bypasses row-level security,
-- gets SELECT and DELETE on it.

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS signup_billing_outbox (
    account_id  uuid        NOT NULL PRIMARY KEY REFERENCES accounts(account_id) ON DELETE CASCADE,
    net_prefix  cidr        CHECK ((family(net_prefix) = 4 AND masklen(net_prefix) = 24)
                                OR (family(net_prefix) = 6 AND masklen(net_prefix) = 48)),
    ua_family   text        CHECK (ua_family ~ '^(chrome|edge|firefox|safari|opera|samsung|other|cli|unknown)/(desktop|mobile|unknown)$'),
    created_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT signup_billing_outbox_signals_whole CHECK ((net_prefix IS NULL) = (ua_family IS NULL))
);

ALTER TABLE signup_billing_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE signup_billing_outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS signup_billing_outbox_tenant ON signup_billing_outbox;
CREATE POLICY signup_billing_outbox_tenant ON signup_billing_outbox
    USING (account_id = sbci_current_account())
    WITH CHECK (account_id = sbci_current_account());

COMMENT ON TABLE signup_billing_outbox IS
    'F002: the sign-up record queued for central billing (only while SBCI_CENTRAL_BILLING_URL is set): network prefix (/24 or /48) and browser family only; deleted when sent or after 90 days.';

GRANT SELECT, INSERT, DELETE ON signup_billing_outbox TO sbci_api, sbci_app;

-- The retention pass across accounts. It never runs on a time later than the
-- database's own clock, so a caller cannot age rows out early.
CREATE OR REPLACE FUNCTION sbci_sweep_signup_outbox(p_now timestamptz)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_now timestamptz := LEAST(p_now, clock_timestamp());
    n     bigint;
BEGIN
    DELETE FROM public.signup_billing_outbox WHERE created_at < v_now - interval '90 days';
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END$$;

ALTER FUNCTION sbci_sweep_signup_outbox(timestamptz) OWNER TO sbci_defs;
GRANT SELECT, DELETE ON signup_billing_outbox TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_sweep_signup_outbox(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_sweep_signup_outbox(timestamptz) TO sbci_api, sbci_app;
