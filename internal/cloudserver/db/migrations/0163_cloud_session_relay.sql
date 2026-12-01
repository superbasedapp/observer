-- 0163_cloud_session_relay.sql - the sealed cloud-session relay (lane CCP-C,
-- plan docs/plans/cloud-agents/claude-code-cloud-plugin-plan-2026-11-29.md
-- section 6, operator ruling CCP-Q3 / L-432; docs/cloud-sessions.md
-- "Individual delivery through the sealed relay"; ledger CCPLUG-3).
--
-- step: contract
--
-- Contract only because migcheck treats every REVOKE as one (rule "revoke"),
-- as for 0140, 0151, 0152 and 0155: the step creates two new tables and two
-- new functions and revokes PUBLIC on the new functions, so nothing the
-- running release uses changes.
--
-- Lane note: numbered 0163 because another branch holds 0162; the lead
-- renumbers at integration.
--
-- An individual's Claude Code cloud session seals each capture batch to the
-- owner's node X25519 key inside the VM, and puts the ciphertext here. The
-- relay cannot read it. The node pulls it with its device credential (PoP),
-- opens it, lands it, and acks; the ack deletes it. A frame the node never
-- collects is deleted by the sweep at expires_at (7 days).
--
-- Two tenant tables (RLS ENABLE + FORCE + the account policy):
--   relay_inboxes  one active inbox per account: the node's public key, its
--                  key id, the put token's sha256 (the secret is shown once
--                  and stored nowhere), the consent text version.
--   relay_frames   ciphertext only, with its size, key id, arrival time,
--                  expiry and pull lease. No plaintext column exists.
-- Two SECURITY DEFINER functions:
--   sbci_relay_resolve_token  the put route's bootstrap lookup (the VM holds
--                             no device credential, only the put token), the
--                             sbci_introspect_token pattern.
--   sbci_sweep_expired_relay_frames  the cross-tenant TTL sweep, the
--                             sbci_sweep_expired_exports pattern.
-- The account-deletion pass purges both tables (store/deletion.go).

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS relay_inboxes (
    inbox_id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id       uuid        NOT NULL REFERENCES accounts(account_id),
    device_id        uuid        NOT NULL,
    key_id           text        NOT NULL CHECK (key_id ~ '^[0-9a-f]{16}$'),
    public_key       bytea       NOT NULL CHECK (octet_length(public_key) = 32),
    token_hash       text        NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    consent_version  text        NOT NULL CHECK (length(consent_version) BETWEEN 1 AND 64),
    created_at       timestamptz NOT NULL DEFAULT now(),
    token_expires_at timestamptz NOT NULL,
    revoked_at       timestamptz,
    last_put_at      timestamptz,
    put_count        bigint      NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX IF NOT EXISTS relay_inboxes_one_active
    ON relay_inboxes (account_id) WHERE revoked_at IS NULL;

-- The target of relay_frames' composite key (lane CCP-INT finding D9): a
-- frame belongs to exactly its inbox's account and key.
ALTER TABLE relay_inboxes DROP CONSTRAINT IF EXISTS relay_inboxes_inbox_account_key;
ALTER TABLE relay_inboxes ADD CONSTRAINT relay_inboxes_inbox_account_key UNIQUE (inbox_id, account_id, key_id);

CREATE TABLE IF NOT EXISTS relay_frames (
    frame_id     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    inbox_id     uuid        NOT NULL,
    account_id   uuid        NOT NULL REFERENCES accounts(account_id),
    key_id       text        NOT NULL CHECK (key_id ~ '^[0-9a-f]{16}$'),
    ciphertext   bytea       NOT NULL CHECK (octet_length(ciphertext) BETWEEN 72 AND 8388608),
    size_bytes   integer     NOT NULL CHECK (size_bytes > 0),
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    leased_until timestamptz,
    -- A frame row can only name its own inbox's account and key: neither a
    -- frame filed under another account nor one under a key the inbox does
    -- not hold can exist (finding D9; the put route checks the same).
    CONSTRAINT relay_frames_inbox_fk FOREIGN KEY (inbox_id, account_id, key_id)
        REFERENCES relay_inboxes (inbox_id, account_id, key_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS relay_frames_inbox_idx  ON relay_frames (inbox_id, created_at);
CREATE INDEX IF NOT EXISTS relay_frames_expiry_idx ON relay_frames (expires_at);
CREATE INDEX IF NOT EXISTS relay_frames_account_idx ON relay_frames (account_id);

ALTER TABLE relay_inboxes ENABLE ROW LEVEL SECURITY;
ALTER TABLE relay_inboxes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS relay_inboxes_tenant ON relay_inboxes;
CREATE POLICY relay_inboxes_tenant ON relay_inboxes
    USING (account_id = sbci_current_account())
    WITH CHECK (account_id = sbci_current_account());

ALTER TABLE relay_frames ENABLE ROW LEVEL SECURITY;
ALTER TABLE relay_frames FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS relay_frames_tenant ON relay_frames;
CREATE POLICY relay_frames_tenant ON relay_frames
    USING (account_id = sbci_current_account())
    WITH CHECK (account_id = sbci_current_account());

-- The serve role registers, puts, pulls, acks, revokes and purges on deletion;
-- sbci_app is the shared/admin + test role. RLS is the isolation boundary.
GRANT SELECT, INSERT, UPDATE, DELETE ON relay_inboxes TO sbci_api, sbci_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON relay_frames  TO sbci_api, sbci_app;

-- The put route's token lookup. Returns the inbox a token hash names, with
-- the account's status, so the route can refuse a revoked, expired or
-- deleted-account token. Reads no frame.
CREATE OR REPLACE FUNCTION sbci_relay_resolve_token(p_token_hash text)
RETURNS TABLE (
    inbox_id         uuid,
    account_id       uuid,
    key_id           text,
    token_expires_at timestamptz,
    revoked_at       timestamptz,
    account_status   text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN QUERY
    SELECT i.inbox_id, i.account_id, i.key_id, i.token_expires_at, i.revoked_at, a.status
      FROM public.relay_inboxes i
      JOIN public.accounts a ON a.account_id = i.account_id
     WHERE i.token_hash = p_token_hash;
END$$;

ALTER FUNCTION sbci_relay_resolve_token(text) OWNER TO sbci_defs;
GRANT SELECT ON relay_inboxes TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_relay_resolve_token(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_relay_resolve_token(text) TO sbci_api, sbci_app;

-- The cross-tenant retention sweep: every frame past its own expires_at,
-- whatever the account's state; and every REVOKED inbox record whose put
-- token has expired (lane CCP-INT finding D7: a revoked inbox is kept only
-- while its token could still be presented, so the put route can answer
-- relay_token_revoked; after that the record is gone). Returns the rows
-- deleted (frames plus inbox records).
CREATE OR REPLACE FUNCTION sbci_sweep_expired_relay_frames(p_now timestamptz)
RETURNS int
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_frames  int;
    v_inboxes int;
BEGIN
    DELETE FROM public.relay_frames WHERE expires_at <= p_now;
    GET DIAGNOSTICS v_frames = ROW_COUNT;
    DELETE FROM public.relay_inboxes WHERE revoked_at IS NOT NULL AND token_expires_at <= p_now;
    GET DIAGNOSTICS v_inboxes = ROW_COUNT;
    RETURN v_frames + v_inboxes;
END$$;

ALTER FUNCTION sbci_sweep_expired_relay_frames(timestamptz) OWNER TO sbci_defs;
GRANT SELECT, DELETE ON relay_frames TO sbci_defs;
GRANT DELETE ON relay_inboxes TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_sweep_expired_relay_frames(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_sweep_expired_relay_frames(timestamptz) TO sbci_api, sbci_app;
