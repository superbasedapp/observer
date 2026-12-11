-- 0168_usage_credits.sql - usage credits and single billing (release
-- v1.49.1, lane credits; design docs/plans/credits-billing-design-2026-12-07.md,
-- operator reference docs/credits-billing.md, ledger rows CREDITS-1..8 in
-- docs/security.md).
--
-- step: expand
--
-- WHY. Operator ruling 2026-12-07: one billing for everything (SandHold usage
-- and every other metered superbased usage), usage credits of $10 with no
-- card and $80 in total with a card, then pay-as-you-go. observer-cloud
-- becomes the one billing service. These tables are its state. Every table is SYSTEM data reached only through
-- internal/cloudserver/store/credits*.go (the one SQL seam), with no tenant
-- RLS: a wallet is keyed by a (client, org) pair, never by the
-- signed-in account's GUC. No personal data beyond the following:
-- no email or name is kept for a wallet, sign-up signals are hashes of a
-- network prefix and a browser family (90 days), a notice's address and text
-- are cleared once it is sent or suppressed.
--
-- Money is integer US cents. The ledger is append-only (trigger below).

SET LOCAL lock_timeout = '5s';

-- A billing account ("wallet"). wallet_id is the billing account id.
CREATE TABLE credit_wallets (
    wallet_id           text PRIMARY KEY CHECK (wallet_id ~ '^acc_[a-z0-9]{26}$'),
    customer_id         text NOT NULL UNIQUE CHECK (customer_id ~ '^cus_[a-z0-9]{26}$'),
    -- The Observer account whose own wallet this is (portal), when it is one.
    observer_account_id uuid UNIQUE REFERENCES accounts(account_id) ON DELETE SET NULL,
    -- The monthly pay-as-you-go spend cap (design section 2.2), whole dollars.
    cap_cents           bigint NOT NULL DEFAULT 10000 CHECK (cap_cents >= 0 AND cap_cents % 100 = 0),
    held                boolean NOT NULL DEFAULT false,
    held_reason         text NOT NULL DEFAULT '' CHECK (length(held_reason) <= 200),
    payment_failed      boolean NOT NULL DEFAULT false,
    -- Auto top-up is off, with why ('' is on): a declined auto top-up turns
    -- it off until the customer turns it on again or changes the card.
    auto_topup_off      text NOT NULL DEFAULT '' CHECK (length(auto_topup_off) <= 200),
    -- When a chargeable card was first on file (never cleared): a month
    -- that ended after it is owed, not forgiven, even if the card is gone.
    card_since          timestamptz,
    closed_at           timestamptz,
    created_at          timestamptz NOT NULL,
    updated_at          timestamptz NOT NULL
);

-- Every change of a wallet's spend cap, with the month's pay-as-you-go
-- spend at that moment: the month close bills usage under the cap in force
-- when it accrued, so a lowering never un-bills what was already billable
-- (credits.BillableLimit).
CREATE TABLE credit_cap_changes (
    id         bigserial PRIMARY KEY,
    wallet_id  text NOT NULL REFERENCES credit_wallets(wallet_id),
    from_cents bigint NOT NULL CHECK (from_cents >= 0),
    to_cents   bigint NOT NULL CHECK (to_cents >= 0),
    payg_cents bigint NOT NULL DEFAULT 0 CHECK (payg_cents >= 0),
    at         timestamptz NOT NULL
);
CREATE INDEX credit_cap_changes_wallet_at ON credit_cap_changes (wallet_id, at);

-- A (client, org) pair reaching a wallet: node:<name> for a SandHold
-- node, app:observer-cloud for Observer's own products.
CREATE TABLE credit_wallet_refs (
    client     text NOT NULL CHECK (client ~ '^(node|app):[A-Za-z0-9._-]{1,64}$'),
    org        text NOT NULL CHECK (org <> '' AND length(org) <= 128),
    wallet_id  text NOT NULL REFERENCES credit_wallets(wallet_id),
    created_at timestamptz NOT NULL,
    closed_at  timestamptz,
    PRIMARY KEY (client, org)
);
CREATE INDEX credit_wallet_refs_wallet ON credit_wallet_refs (wallet_id);

-- The ledger: append-only, one row per fact, idempotent by source_ref.
CREATE TABLE credit_ledger (
    id          bigserial PRIMARY KEY,
    wallet_id   text NOT NULL REFERENCES credit_wallets(wallet_id),
    kind        text NOT NULL CHECK (kind IN ('grant', 'usage', 'topup', 'payment', 'writeoff', 'import', 'transfer', 'refund')),
    product     text CHECK (product IS NULL OR product ~ '^[a-z0-9_.]{1,64}$'),
    cents       bigint NOT NULL,
    source_ref  text NOT NULL CHECK (source_ref <> '' AND length(source_ref) <= 300),
    period      text CHECK (period IS NULL OR period ~ '^[0-9]{4}-[0-9]{2}$'),
    note        text NOT NULL DEFAULT '' CHECK (length(note) <= 300),
    created_at  timestamptz NOT NULL,
    UNIQUE (wallet_id, source_ref)
);
CREATE INDEX credit_ledger_wallet_period ON credit_ledger (wallet_id, period);

CREATE FUNCTION credit_ledger_append_only() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'credit_ledger is append-only: write a new row instead';
END;
$$;
CREATE TRIGGER credit_ledger_no_update BEFORE UPDATE OR DELETE ON credit_ledger
    FOR EACH ROW EXECUTE FUNCTION credit_ledger_append_only();

-- A verified identity a wallet is linked by (design section 2.3): an
-- Observer account id proven by a sign-in, never an email. A second wallet
-- presenting a bound identity has its refs moved onto the first.
CREATE TABLE credit_wallet_identities (
    identity_key text PRIMARY KEY CHECK (identity_key ~ '^acct:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    wallet_id    text NOT NULL REFERENCES credit_wallets(wallet_id),
    bound_at     timestamptz NOT NULL
);
CREATE INDEX credit_wallet_identities_wallet ON credit_wallet_identities (wallet_id);

-- Usage batches as received, per client.
CREATE TABLE credit_usage_batches (
    client      text NOT NULL,
    seq         bigint NOT NULL CHECK (seq >= 1),
    body_sha256 text NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
    received_at timestamptz NOT NULL,
    PRIMARY KEY (client, seq)
);

-- One usage record of a batch: seconds per meter in one window.
CREATE TABLE credit_usage (
    id            bigserial PRIMARY KEY,
    client        text NOT NULL,
    org           text NOT NULL,
    batch_seq     bigint NOT NULL,
    window_start  timestamptz NOT NULL,
    minutes       int NOT NULL CHECK (minutes BETWEEN 1 AND 60),
    tier          text NOT NULL DEFAULT '' CHECK (length(tier) <= 64),
    period        text NOT NULL CHECK (period ~ '^[0-9]{4}-[0-9]{2}$'),
    vcpu_seconds  double precision NOT NULL CHECK (vcpu_seconds >= 0),
    gib_seconds   double precision NOT NULL CHECK (gib_seconds >= 0),
    hibernate_gib_seconds double precision NOT NULL CHECK (hibernate_gib_seconds >= 0),
    suspend_gib_seconds   double precision NOT NULL CHECK (suspend_gib_seconds >= 0),
    FOREIGN KEY (client, batch_seq) REFERENCES credit_usage_batches(client, seq)
);
CREATE INDEX credit_usage_ref_period ON credit_usage (client, org, period);

-- A ref's closed month.
CREATE TABLE credit_invoices (
    invoice_id           text PRIMARY KEY CHECK (invoice_id ~ '^inv_[a-z0-9]{26}$'),
    client               text NOT NULL,
    org                  text NOT NULL,
    wallet_id            text NOT NULL REFERENCES credit_wallets(wallet_id),
    period               text NOT NULL CHECK (period ~ '^[0-9]{4}-[0-9]{2}$'),
    usage_cents          bigint NOT NULL CHECK (usage_cents >= 0),
    credit_applied_cents bigint NOT NULL CHECK (credit_applied_cents >= 0),
    billed_cents         bigint NOT NULL CHECK (billed_cents >= 0),
    forgiven_cents       bigint NOT NULL CHECK (forgiven_cents >= 0),
    busy_cpu_seconds     double precision NOT NULL DEFAULT 0,
    extra_commands       double precision NOT NULL DEFAULT 0,
    command_fee_per_1000 double precision NOT NULL DEFAULT 0,
    node_billed_cents    bigint NOT NULL DEFAULT 0,
    status               text NOT NULL CHECK (status IN ('paid', 'open', 'failed')),
    provider             text NOT NULL,
    created_at           timestamptz NOT NULL,
    updated_at           timestamptz NOT NULL,
    UNIQUE (client, org, period)
);
CREATE INDEX credit_invoices_wallet_period ON credit_invoices (wallet_id, period);

-- A charge to the card on file: the month's pay-as-you-go (kind monthly,
-- ref = the period) or a node's auto top-up (kind auto_topup, ref = the
-- node's ref).
CREATE TABLE credit_charges (
    charge_id     text PRIMARY KEY CHECK (charge_id ~ '^chg_[a-z0-9]{26}$'),
    wallet_id     text NOT NULL REFERENCES credit_wallets(wallet_id),
    kind          text NOT NULL CHECK (kind IN ('monthly', 'auto_topup')),
    ref           text NOT NULL CHECK (ref <> '' AND length(ref) <= 200),
    cents         bigint NOT NULL CHECK (cents > 0),
    -- written_off: a charge that can never be sent or paid again (owed by a
    -- card an account deletion removed, or an auto top-up past the cap):
    -- forgiven, never resent.
    status        text NOT NULL CHECK (status IN ('pending', 'paid', 'failed', 'written_off')),
    provider      text NOT NULL,
    provider_ref  text NOT NULL DEFAULT '',
    -- Where the request to the provider stands (credits/send.go): sending,
    -- sent, retry (refused, nothing charged: resent hourly) or unknown (no
    -- clear answer: the operator checks the provider first).
    send_state    text NOT NULL DEFAULT 'sending' CHECK (send_state IN ('sending', 'sent', 'retry', 'unknown')),
    send_error    text NOT NULL DEFAULT '' CHECK (length(send_error) <= 500),
    send_attempts integer NOT NULL DEFAULT 0 CHECK (send_attempts >= 0),
    -- The provider transactions this charge was sent as before it was
    -- reopened on a replaced card: a late payment of one is still this
    -- charge's (credited as an overpayment once the charge is paid).
    prior_provider_refs text[] NOT NULL DEFAULT '{}' CHECK (cardinality(prior_provider_refs) <= 20),
    -- The provider subscription the charge was last sent to: a charge
    -- without a clear answer is reconciled against it, and its webhook is
    -- taken on it, even after the card on file was replaced.
    subscription_id text NOT NULL DEFAULT '' CHECK (length(subscription_id) <= 200),
    -- When the account deletion that removed the card this charge was owed
    -- by committed: the charge is never sent again (not to a card a linked
    -- org saves later either) and is written off once it fails or waits
    -- for a resend. A charge opened after the deletion never has it.
    orphaned_at   timestamptz,
    created_at    timestamptz NOT NULL,
    updated_at    timestamptz NOT NULL,
    UNIQUE (wallet_id, kind, ref)
);

-- A Paddle transaction of a wallet that had a chargeback (or a chargeback
-- warning): open until Paddle reverses it. A reversed chargeback lifts the
-- wallet's chargeback hold only when none of its other chargebacks is open
-- (credits.LiftAfterReverse). A reversal is final for the transaction.
CREATE TABLE credit_chargebacks (
    transaction_id text PRIMARY KEY CHECK (transaction_id <> '' AND length(transaction_id) <= 64),
    wallet_id      text NOT NULL REFERENCES credit_wallets(wallet_id),
    open           boolean NOT NULL,
    updated_at     timestamptz NOT NULL
);
CREATE INDEX credit_chargebacks_wallet_open ON credit_chargebacks (wallet_id) WHERE open;

-- The card on file of a wallet (display facts and Paddle ids only).
CREATE TABLE credit_cards (
    wallet_id              text PRIMARY KEY REFERENCES credit_wallets(wallet_id),
    provider               text NOT NULL CHECK (provider <> ''),
    chargeable             boolean NOT NULL,
    pm                     text NOT NULL DEFAULT '',
    brand                  text NOT NULL DEFAULT '',
    last4                  text NOT NULL DEFAULT '' CHECK (last4 ~ '^[0-9]{0,4}$'),
    exp                    text NOT NULL DEFAULT '',
    fingerprint            text NOT NULL DEFAULT '',
    fingerprint_kind       text NOT NULL DEFAULT '',
    check_ref              text NOT NULL DEFAULT '',
    test_card              boolean NOT NULL DEFAULT false,
    paddle_customer_id     text,
    paddle_subscription_id text UNIQUE,
    saved_at               timestamptz NOT NULL,
    removed_at             timestamptz
);

-- One verified month per card, fleet-wide: the first claim wins.
CREATE TABLE credit_card_claims (
    fingerprint text PRIMARY KEY CHECK (fingerprint <> '' AND length(fingerprint) <= 128),
    client      text NOT NULL,
    org         text NOT NULL,
    wallet_id   text NOT NULL REFERENCES credit_wallets(wallet_id),
    claimed_at  timestamptz NOT NULL,
    -- A claim a node brought with it (an imported fingerprint): it blocks
    -- the card's verified month elsewhere but never earns a Verified
    -- grant here (CreditOwnsClaim does not count it).
    imported    boolean NOT NULL DEFAULT false
);

-- A card or top-up session (a Paddle transaction, or a simulated page).
CREATE TABLE credit_sessions (
    session_id     text PRIMARY KEY CHECK (session_id ~ '^ses_[a-z0-9]{26}$'),
    wallet_id      text NOT NULL REFERENCES credit_wallets(wallet_id),
    client         text NOT NULL,
    org            text NOT NULL,
    purpose        text NOT NULL CHECK (purpose IN ('card', 'topup')),
    amount_cents   bigint NOT NULL CHECK (amount_cents >= 0),
    return_url     text NOT NULL DEFAULT '' CHECK (length(return_url) <= 2048),
    provider       text NOT NULL,
    provider_ref   text NOT NULL DEFAULT '',
    test_card      text NOT NULL DEFAULT '' CHECK (test_card ~ '^[0-9]{0,19}$'),
    status         text NOT NULL CHECK (status IN ('open', 'completed')),
    created_at     timestamptz NOT NULL,
    completed_at   timestamptz
);

-- Each client's feed.
CREATE TABLE credit_events (
    seq    bigserial PRIMARY KEY,
    client text NOT NULL,
    org    text NOT NULL,
    type   text NOT NULL CHECK (type ~ '^[a-z_.]{1,64}$'),
    at     timestamptz NOT NULL,
    data   jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX credit_events_client_seq ON credit_events (client, seq);

-- Terms and DPA acceptances, with the signed request kept as evidence.
CREATE TABLE credit_signups (
    wallet_id   text NOT NULL REFERENCES credit_wallets(wallet_id),
    doc         text NOT NULL CHECK (doc ~ '^[a-z0-9_-]{1,32}$'),
    version     text NOT NULL CHECK (version <> '' AND length(version) <= 64),
    accepted_at timestamptz NOT NULL,
    client      text NOT NULL,
    org         text NOT NULL,
    evidence    jsonb NOT NULL,
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY (wallet_id, doc, version)
);

-- Sign-up signals: hashes of a network prefix (/24 or /48) and a browser
-- family, deleted after expires_at (90 days).
CREATE TABLE credit_signup_signals (
    wallet_id       text NOT NULL REFERENCES credit_wallets(wallet_id),
    net_prefix_hash text NOT NULL CHECK (net_prefix_hash ~ '^[0-9a-f]{64}$'),
    ua_family_hash  text NOT NULL CHECK (ua_family_hash ~ '^[0-9a-f]{64}$'),
    recorded_at     timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    PRIMARY KEY (wallet_id, net_prefix_hash, ua_family_hash)
);
CREATE INDEX credit_signup_signals_expiry ON credit_signup_signals (expires_at);

-- Request nonces seen, per client (replay refusal), swept after 10 minutes.
CREATE TABLE credit_upstream_nonces (
    client  text NOT NULL,
    nonce   text NOT NULL CHECK (nonce ~ '^[0-9a-f]{32}$'),
    seen_at timestamptz NOT NULL,
    PRIMARY KEY (client, nonce)
);
CREATE INDEX credit_upstream_nonces_seen ON credit_upstream_nonces (seen_at);

-- The notice outbox.
CREATE TABLE credit_mail_outbox (
    id          bigserial PRIMARY KEY,
    client      text NOT NULL,
    notice_id   text NOT NULL CHECK (notice_id <> '' AND length(notice_id) <= 128),
    kind        text NOT NULL,
    org         text NOT NULL,
    to_address  text,
    subject     text,
    body        text,
    status      text NOT NULL CHECK (status IN ('queued', 'suppressed', 'sent', 'failed')),
    created_at  timestamptz NOT NULL,
    done_at     timestamptz,
    UNIQUE (client, notice_id)
);

-- Addresses never mailed (a hard bounce or a complaint), by hash.
CREATE TABLE credit_mail_suppressions (
    address_hash text PRIMARY KEY CHECK (address_hash ~ '^[0-9a-f]{64}$'),
    reason       text NOT NULL CHECK (reason IN ('bounce', 'complaint', 'operator')),
    created_at   timestamptz NOT NULL
);

-- Paddle events of the Usage account handled by the credits intake.
CREATE TABLE credit_paddle_events (
    event_id     text PRIMARY KEY CHECK (event_id <> ''),
    event_type   text NOT NULL,
    wallet_id    text REFERENCES credit_wallets(wallet_id),
    received_at  timestamptz NOT NULL,
    processed_at timestamptz,
    -- Why the event moved no credit, for the operator (a currency other
    -- than USD); empty when it was applied.
    refused      text NOT NULL DEFAULT '' CHECK (length(refused) <= 200)
);

COMMENT ON TABLE credit_wallets IS 'Usage credits: a billing account (wallet). SYSTEM data, store/credits.go only. No email or name kept.';
COMMENT ON TABLE credit_ledger IS 'Usage credits ledger: append-only (trigger), integer cents, idempotent by (wallet_id, source_ref). Billing record: retained.';
COMMENT ON TABLE credit_signup_signals IS 'Sign-up signals: sha256 of an IPv4 /24 or IPv6 /48 and of a browser family; deleted at expires_at (90 days).';
COMMENT ON TABLE credit_mail_outbox IS 'Notice outbox: to_address, subject and body are cleared once sent or suppressed.';

-- The api serves billing and the portal; the worker runs the month
-- close and the sweeps; sbci_app is the test and legacy role. Nobody may
-- UPDATE or DELETE the ledger (the trigger refuses it anyway).
GRANT SELECT, INSERT, UPDATE ON credit_wallets, credit_wallet_refs, credit_invoices, credit_charges, credit_cards,
    credit_sessions, credit_paddle_events, credit_chargebacks TO sbci_api, sbci_app, sbci_worker;
GRANT SELECT, INSERT ON credit_ledger, credit_usage_batches, credit_usage, credit_card_claims, credit_events,
    credit_signups, credit_cap_changes TO sbci_api, sbci_app, sbci_worker;
-- An identity binding is purged with its account (the deletion pass).
GRANT SELECT, INSERT, DELETE ON credit_wallet_identities TO sbci_api, sbci_app, sbci_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON credit_signup_signals, credit_upstream_nonces, credit_mail_outbox,
    credit_mail_suppressions TO sbci_api, sbci_app, sbci_worker;
GRANT USAGE, SELECT ON SEQUENCE credit_cap_changes_id_seq, credit_ledger_id_seq, credit_usage_id_seq, credit_events_seq_seq,
    credit_mail_outbox_id_seq TO sbci_api, sbci_app, sbci_worker;
