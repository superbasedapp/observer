-- F002_signup_acceptance.sql - what a person accepted when they created
-- their account, and the sign-up record queued for central billing (T13
-- gaps, 2026-12-06; sandhold_server's POST /billing/v1/accounts/signup).
--
-- step: expand
--
-- WHAT IT IS
--
--   auth_transactions gains the acceptance a login start carried
--   (signup_accept: the canonical "doc:version,..." list the sign-up page
--   showed; signup_accepted_at: when the person started). The callback that
--   CREATES an account records it in signup_acceptances, in the same
--   transaction as the account; an existing account's sign-in records
--   nothing. A new account without an acceptance is refused there (the
--   console's sign-up page is the acceptance step).
--
--   signup_billing_outbox holds the sign-up record still to send to the
--   central billing service (internal/cloudserver/centralbilling). A row is
--   written ONLY while that client is configured (SBCI_CENTRAL_BILLING_URL;
--   off by default): with it off nothing here is written, no network prefix
--   is kept. It holds the network prefix only (an IPv4 /24 or an IPv6 /48,
--   enforced by the cidr type and the CHECK below, never an address) and a
--   coarse browser family, never the raw IP or User-Agent. A row is deleted
--   when the service accepted it, or after 90 days unsent.
--
-- TENANT TABLES. Both carry account_id with the tenant policy (the
-- account_profiles shape, 0033). Deletion matrix: signup_acceptances is
-- RETAINED (a legal record, like consent_events; it leaves with the
-- pseudonymized account row); signup_billing_outbox is PURGED at account
-- deletion (deletion.go).
--
-- Fork track: every statement is idempotent (IF NOT EXISTS, DROP POLICY IF
-- EXISTS before CREATE POLICY, GRANT).

SET LOCAL lock_timeout = '5s';

ALTER TABLE auth_transactions ADD COLUMN IF NOT EXISTS signup_accept text;
ALTER TABLE auth_transactions ADD COLUMN IF NOT EXISTS signup_accepted_at timestamptz;

CREATE TABLE IF NOT EXISTS signup_acceptances (
    account_id  uuid        NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    doc         text        NOT NULL CHECK (doc IN ('terms', 'dpa', 'privacy')),
    version     text        NOT NULL CHECK (version ~ '^[A-Za-z0-9._-]{1,40}$'),
    accepted_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, doc)
);

CREATE TABLE IF NOT EXISTS signup_billing_outbox (
    account_id  uuid        NOT NULL PRIMARY KEY REFERENCES accounts(account_id) ON DELETE CASCADE,
    net_prefix  cidr        CHECK ((family(net_prefix) = 4 AND masklen(net_prefix) = 24)
                                OR (family(net_prefix) = 6 AND masklen(net_prefix) = 48)),
    ua_family   text        CHECK (ua_family ~ '^(chrome|edge|firefox|safari|opera|samsung|other|cli|unknown)/(desktop|mobile|unknown)$'),
    created_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT signup_billing_outbox_signals_whole CHECK ((net_prefix IS NULL) = (ua_family IS NULL))
);

ALTER TABLE signup_acceptances ENABLE ROW LEVEL SECURITY;
ALTER TABLE signup_acceptances FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS signup_acceptances_tenant ON signup_acceptances;
CREATE POLICY signup_acceptances_tenant ON signup_acceptances
    USING (account_id = sbci_current_account())
    WITH CHECK (account_id = sbci_current_account());

ALTER TABLE signup_billing_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE signup_billing_outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS signup_billing_outbox_tenant ON signup_billing_outbox;
CREATE POLICY signup_billing_outbox_tenant ON signup_billing_outbox
    USING (account_id = sbci_current_account())
    WITH CHECK (account_id = sbci_current_account());

COMMENT ON TABLE signup_acceptances IS
    'F002: the document versions a person accepted when their account was created, and when. Retained with the account record (a legal record).';
COMMENT ON TABLE signup_billing_outbox IS
    'F002: the sign-up record queued for central billing (only while SBCI_CENTRAL_BILLING_URL is set): network prefix (/24 or /48) and browser family only; deleted when sent or after 90 days.';

-- The serve process (sbci_api) writes both at sign-in and sends the outbox;
-- sbci_app is the shared/dev role. The worker and aggregator hold nothing.
GRANT SELECT, INSERT ON signup_acceptances TO sbci_api, sbci_app;
GRANT SELECT, INSERT, DELETE ON signup_billing_outbox TO sbci_api, sbci_app;
