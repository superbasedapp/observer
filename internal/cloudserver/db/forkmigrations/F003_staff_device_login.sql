-- F003_staff_device_login.sql - the staff device login (L3, 2026-12-06):
-- a CLI (`observer-cloud staff login`) gets a staff session that a signed-in
-- staff member approved in the staff console with a NEW passkey assertion.
--
-- step: contract
--
-- Contract label: the guarded ADD CONSTRAINT on staff_sessions sits in a DO
-- block, which migcheck cannot see inside (docs/migration-numbering.md,
-- "Step labels and migcheck"). The step itself only adds: a defaulted
-- column, a CHECK that every row already meets, and a new table.
--
-- WHAT IT IS
--
--   staff_device_grants holds one CLI sign-in between its start (POST
--   /staff/auth/device/code, pre-session) and its single collection (POST
--   /staff/auth/device/token), RFC 8628 shaped. The CLI's secret (the device
--   code) is stored only as a SHA-256 hash; the user code is what the staff
--   member types into the console. The approval names the staff member
--   (approved_by), the passkey that asserted (credential_id) and when
--   (approved_at); the assertion ran over a ceremony bound to this grant
--   (approve_ceremony_hash, set by approve/begin, spent by approve/finish).
--   Collection mints the session in the same transaction and stamps
--   collected_at, so a device code yields at most one session.
--
--   staff_sessions.method says how a session was minted: 'webauthn' (the
--   browser's assertion, every older row) or 'device' (a collected grant).
--   A device session's webauthn_at is the approving assertion's time, so its
--   write freshness window (staffauth.FreshAssertionWindow) is the
--   browser's, and its absolute life runs from the approval, never longer
--   than a browser session's (the 12-hour CHECK of 0069 still applies).
--
-- No customer data: staff ids, a credential id, the asking address and a
-- client label of at most 60 printable characters. Expired grants are
-- deleted by the code route as it runs (bounded batch); rows are never
-- updated after collection, denial or expiry.
--
-- Fork track: every statement is idempotent (IF NOT EXISTS, a guarded
-- constraint, DROP POLICY IF EXISTS before CREATE POLICY, GRANT).

SET LOCAL lock_timeout = '5s';

ALTER TABLE staff_sessions ADD COLUMN IF NOT EXISTS method text NOT NULL DEFAULT 'webauthn';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'staff_sessions_method') THEN
        ALTER TABLE staff_sessions ADD CONSTRAINT staff_sessions_method CHECK (method IN ('webauthn', 'device'));
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS staff_device_grants (
    device_hash           text        NOT NULL PRIMARY KEY CHECK (device_hash ~ '^[0-9a-f]{64}$'),
    user_code             text        NOT NULL CHECK (user_code ~ '^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$'),
    client                text        NOT NULL CHECK (char_length(client) BETWEEN 1 AND 60),
    remote                text        NOT NULL CHECK (char_length(remote) BETWEEN 1 AND 64),
    network               text        NOT NULL CHECK (char_length(network) BETWEEN 1 AND 64),
    created_at            timestamptz NOT NULL,
    expires_at            timestamptz NOT NULL,
    last_poll_at          timestamptz,
    approve_ceremony_hash text        CHECK (approve_ceremony_hash IS NULL OR approve_ceremony_hash ~ '^[0-9a-f]{64}$'),
    approve_staff_id      uuid        REFERENCES staff_users (staff_id),
    approved_by           uuid        REFERENCES staff_users (staff_id),
    credential_id         bytea       REFERENCES staff_webauthn_credentials (credential_id),
    approved_at           timestamptz,
    denied_by             uuid        REFERENCES staff_users (staff_id),
    denied_at             timestamptz,
    collected_at          timestamptz,
    CONSTRAINT staff_device_grants_short_lived CHECK (expires_at > created_at AND expires_at <= created_at + interval '15 minutes'),
    CONSTRAINT staff_device_grants_approval_whole CHECK (
        (approved_by IS NULL) = (approved_at IS NULL) AND (approved_by IS NULL) = (credential_id IS NULL)),
    CONSTRAINT staff_device_grants_denial_whole CHECK ((denied_by IS NULL) = (denied_at IS NULL)),
    CONSTRAINT staff_device_grants_one_decision CHECK (approved_at IS NULL OR denied_at IS NULL),
    CONSTRAINT staff_device_grants_collected_approved CHECK (collected_at IS NULL OR approved_at IS NOT NULL),
    CONSTRAINT staff_device_grants_ceremony_owner CHECK ((approve_ceremony_hash IS NULL) = (approve_staff_id IS NULL))
);

-- A waiting user code is unique, so a typed code names one grant.
CREATE UNIQUE INDEX IF NOT EXISTS staff_device_grants_waiting_code ON staff_device_grants (user_code)
    WHERE approved_at IS NULL AND denied_at IS NULL;
CREATE INDEX IF NOT EXISTS staff_device_grants_expires ON staff_device_grants (expires_at);

ALTER TABLE staff_device_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE staff_device_grants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS staff_device_grants_staff ON staff_device_grants;
CREATE POLICY staff_device_grants_staff ON staff_device_grants
    FOR ALL TO sbci_staff USING (true) WITH CHECK (true);

COMMENT ON TABLE staff_device_grants IS
    'F003 (L3): staff device logins between start and their single collection; device code by hash; the approval names the staff member and the passkey of its own assertion.';
COMMENT ON COLUMN staff_sessions.method IS
    'F003 (L3): webauthn (a browser assertion) or device (a collected staff device login; webauthn_at is the approving assertion).';

-- The staff process (sbci_staff) is the only role that reads or writes the
-- grants; sbci_api, the worker and the aggregator hold nothing. The grant
-- columns a decision or a poll changes are the only updatable ones.
GRANT SELECT, INSERT, DELETE ON staff_device_grants TO sbci_staff;
GRANT UPDATE (last_poll_at, approve_ceremony_hash, approve_staff_id, approved_by, credential_id, approved_at,
              denied_by, denied_at, collected_at) ON staff_device_grants TO sbci_staff;
