-- F001_telemetry_lane.sql — the anonymous baseline-telemetry lane (telemetry
-- plan Step 5.2, revised 2026-10-17: the planner fork's
-- docs/plans/baseline-telemetry-implementation-plan.md §5.2).
--
-- WHAT IT IS
--
--   A machine with only its cloud device key (the same Ed25519 key cloudcred
--   holds for cloud intelligence; no account, no WorkOS sign-in) exchanges a
--   signed nonce for a short-lived TELEMETRY-ONLY token, then uploads
--   content-free contract-v1.1.0 envelopes under that token plus a cloudpop
--   proof. The install id is derived from the device thumbprint, so it is
--   stable per key and a new key is a new install.
--
-- ROW-LEVEL SECURITY
--
--   These rows have no account, so the account context
--   (sbci_current_account()) cannot scope them. F005 gives them row-level
--   security under an install context of their own and replaces the grants
--   below with least-privilege ones. Every query names its install_id
--   explicitly; the API derives that id from the verified token, never from a
--   request field. The deletion matrix classifies every table here as
--   "excluded" (no account linkage); an install deletes its own rows through
--   DELETE /v1/telemetry/me.
--
-- CONTENT
--
--   telemetry_events.fields holds only what the contract's per-event closed
--   allow-lists admit (internal/telemetry/contract.ValidateEnvelope runs
--   before any insert): counters, closed vocabularies, bounded numbers. No
--   prompt, output, path or free text exists in the wire contract.
--   telemetry_quarantine keeps a reason and a size only, never the body.
--
-- step: contract
--
-- New tables only, but the step ends by revoking PUBLIC's default
-- privileges on them, which migcheck's revoke rule labels a contract step.
-- Nothing older reads these tables, so no running release depends on the
-- revoked privileges. (Fork-numbered 0045 before the 2026-11-25 upstream
-- sync and 0155/0160 after it; none of those numbers reached a deployed
-- cloud database. Since 2026-11-29 it is step F001 of the cloud store's
-- fork-owned track, internal/migplan/forktrack, and every statement is
-- idempotent: IF NOT EXISTS, ON CONFLICT DO NOTHING, GRANT and REVOKE.)

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS telemetry_installs (
    install_id   text        PRIMARY KEY CHECK (install_id ~ '^inst-[0-9a-f]{12}$'),
    public_key   bytea       NOT NULL CHECK (octet_length(public_key) = 32),
    thumbprint   text        NOT NULL UNIQUE,
    -- The consented tier the server admits events under (contract tiers;
    -- 'usage' is stored normalized to 'baseline').
    tier         text        NOT NULL DEFAULT 'baseline'
                 CHECK (tier IN ('off', 'baseline', 'enrichment', 'error', 'deep')),
    -- sha256 of the deep-diagnostics disclosure the client accepted; required
    -- (non-NULL) whenever tier = 'deep'.
    deep_digest  text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    revoked_at   timestamptz,
    CHECK (tier <> 'deep' OR deep_digest IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS telemetry_installs_created_idx ON telemetry_installs (created_at);

CREATE TABLE IF NOT EXISTS telemetry_tokens (
    token_hash  text        PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    install_id  text        NOT NULL REFERENCES telemetry_installs(install_id) ON DELETE CASCADE,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    revoked_at  timestamptz
);
CREATE INDEX IF NOT EXISTS telemetry_tokens_install_idx ON telemetry_tokens (install_id);
CREATE INDEX IF NOT EXISTS telemetry_tokens_expiry_idx  ON telemetry_tokens (expires_at);

-- Per-install cloudpop jti replay cache (the account-scoped pop_replay cannot
-- hold rows with no account).
CREATE TABLE IF NOT EXISTS telemetry_pop_replay (
    install_id  text        NOT NULL REFERENCES telemetry_installs(install_id) ON DELETE CASCADE,
    jti         text        NOT NULL,
    expires_at  timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (install_id, jti)
);
CREATE INDEX IF NOT EXISTS telemetry_pop_replay_expiry_idx ON telemetry_pop_replay (expires_at);

CREATE TABLE IF NOT EXISTS telemetry_batches (
    batch_uuid       uuid        PRIMARY KEY,
    install_id       text        NOT NULL REFERENCES telemetry_installs(install_id) ON DELETE CASCADE,
    contract_version text        NOT NULL,
    client_version   text        NOT NULL,
    os               text        NOT NULL,
    arch             text        NOT NULL,
    event_count      integer     NOT NULL CHECK (event_count >= 0),
    received_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS telemetry_batches_install_idx ON telemetry_batches (install_id, received_at);

CREATE TABLE IF NOT EXISTS telemetry_events (
    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    install_id  text        NOT NULL REFERENCES telemetry_installs(install_id) ON DELETE CASCADE,
    batch_uuid  uuid        NOT NULL REFERENCES telemetry_batches(batch_uuid) ON DELETE CASCADE,
    seq         bigint      NOT NULL,
    event       text        NOT NULL,
    event_ts    timestamptz NOT NULL,
    -- true for events only the deep tier may emit (90-day retention).
    deep_only   boolean     NOT NULL DEFAULT false,
    fields      jsonb       NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (install_id, seq)
);
CREATE INDEX IF NOT EXISTS telemetry_events_install_ts_idx ON telemetry_events (install_id, event_ts);
CREATE INDEX IF NOT EXISTS telemetry_events_received_idx   ON telemetry_events (received_at);

-- Refused envelopes: reason + size only (the body is never kept). install_id
-- is the VERIFIED token's install, never a value read from the refused body.
CREATE TABLE IF NOT EXISTS telemetry_quarantine (
    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    install_id  text        REFERENCES telemetry_installs(install_id) ON DELETE CASCADE,
    reason      text        NOT NULL CHECK (octet_length(reason) BETWEEN 1 AND 64),
    body_bytes  integer     NOT NULL CHECK (body_bytes >= 0),
    received_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS telemetry_quarantine_received_idx ON telemetry_quarantine (received_at);

-- The rail's own pause switch (operator: observer-cloud kill-switch
-- --telemetry). Active ⇒ ingest refuses with 503 and /v1/telemetry/config
-- reports max_tier "off". Seeded ACTIVE (v1.49.1 fork-merge lead ruling B7,
-- 2026-12-10): a store that runs this step takes no telemetry until the
-- operator turns ingest on, at the production roll, by releasing the switch.
-- An existing row is left as it is.
INSERT INTO kill_switches (scope, key, active, generation)
    VALUES ('global', 'telemetry', true, 0)
    ON CONFLICT (scope, key) DO NOTHING;

-- Grants. sbci_api runs the lane and its sweeps (serve process); sbci_app is
-- the shared/dev role. The worker never touches telemetry.
GRANT SELECT, INSERT, UPDATE, DELETE ON
    telemetry_installs, telemetry_tokens, telemetry_pop_replay,
    telemetry_batches, telemetry_events, telemetry_quarantine
TO sbci_api, sbci_app;
GRANT USAGE, SELECT ON SEQUENCE telemetry_events_id_seq, telemetry_quarantine_id_seq
TO sbci_api, sbci_app;
REVOKE ALL ON
    telemetry_installs, telemetry_tokens, telemetry_pop_replay,
    telemetry_batches, telemetry_events, telemetry_quarantine
FROM PUBLIC, sbci_worker, sbci_aggregator;
