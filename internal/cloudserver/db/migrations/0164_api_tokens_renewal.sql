-- 0164_api_tokens_renewal.sql - the browser-connected machine's sign-in
-- renewal (RELAY-LT-1, decision log L-450; docs/cloud-intelligence.md
-- "Sign-in kinds and renewal"; docs/security.md CLOUD-RENEW-1).
--
-- step: expand
--
-- A machine signed in through the connect flow holds an API token (one
-- hour) and no WorkOS material, so before this step nothing could mint it a
-- new token and every daemon-driven cloud call stopped an hour after the
-- browser sign-in. POST /v1/auth/renew renews it: the machine presents its
-- stored token with a proof of possession by the device key the token is
-- bound to (store.RenewDeviceToken, connectflow.RenewDecision).
--
-- Three nullable or defaulted columns on api_tokens, nothing else:
--
--   renewable   true for a token a connect approval delivered or a renewal
--               minted; only such a token may be renewed. Every row before
--               this step reads false; a connect-delivered token from
--               before it is still recognised through
--               connect_requests.delivered_token, so the machines signed in
--               before the roll heal without a data step.
--   renewed_at  set when a renewal consumed the token (the token is also
--               revoked then). It tells "another process on the same machine
--               renewed this a moment ago" (renewable again within the
--               grace, connectflow.RenewGrace) from "this token was signed
--               out" (revoked_at alone).
--   renewed_to  the token the last renewal of this one minted. A chain keeps
--               ONE live token: a repeat inside the grace supersedes the
--               previous successor (marks it renewed and points it at the
--               new one), and a renewed token whose successor was revoked by
--               anything but a renewal (a sign-out, a disconnect) is never
--               renewed again, so a sign-out cannot be undone by renewing
--               the token before it. No foreign key: the account deletion
--               pass deletes the whole chain together.
--
-- The columns live on the existing tenant table (RLS ENABLE + FORCE and the
-- account policy since 0004); the table-level grants of 0015 (sbci_api:
-- SELECT, INSERT, UPDATE) and 0019 (DELETE) cover them, and the account
-- deletion pass already deletes the rows. Adding a column with a constant
-- default rewrites nothing.

SET LOCAL lock_timeout = '5s';

ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS renewable boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS renewed_at timestamptz,
    ADD COLUMN IF NOT EXISTS renewed_to uuid;

COMMENT ON COLUMN api_tokens.renewable IS
    'A connect-delivered or renewal-minted token: POST /v1/auth/renew may renew it (CLOUD-RENEW-1).';
COMMENT ON COLUMN api_tokens.renewed_at IS
    'When a renewal consumed this token (it is revoked then too; CLOUD-RENEW-1).';
COMMENT ON COLUMN api_tokens.renewed_to IS
    'The token the last renewal of this one minted; the chain keeps one live token (CLOUD-RENEW-1).';
