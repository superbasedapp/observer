-- 0166_portal_signin_time_and_provider_session.sql - a portal sign-in records
-- when the person last actively authenticated, and the identity provider's
-- own session id, so a recent sign-in counts as fresh for a step-up and
-- sign-out can end the provider's session too (release v1.49.0, lanes
-- v149-auth-ux, v149-fix-auth and v149-r2-auth; docs/security.md STEPUP-3 and
-- PORTAL-LOGOUT-1).
--
-- step: expand
--
-- WHY. browser_sessions.authenticated_at (0083) is written only by a FORCED
-- AuthKit sign-in, so an ordinary sign-in carried no authentication time, the
-- platform OIDC issuer signed no auth_time, and an organization's dashboard
-- asked for a fresh sign-in on the first privileged save after every ordinary
-- sign-in. And a portal sign-out revoked only the portal session, so AuthKit
-- signed the next sign-in straight back in as the same person: there was no
-- way to sign in as somebody else.
--
-- Two nullable columns on browser_sessions:
--
--   signed_in_at         when the person last actively authenticated for the
--                        session: AuthKit's own auth_time claim when the
--                        access token carries it (clamped to the callback);
--                        otherwise decided from AuthKit's session id
--                        (store.signInTimeRules: a forced leg or a new
--                        AuthKit session is the callback instant, a silent
--                        reuse of a session the account already brought
--                        keeps that session's time, no session id is NULL).
--                        A completed portal step-up moves it. It is NOT the
--                        callback instant as such: AuthKit answers an
--                        ordinary sign-in silently from its own session. The
--                        issuer signs it as auth_time and checks max_age
--                        against it. Nor is it the forced-authentication
--                        time: a demand for a fresh
--                        sign-in (prompt=login, max_age=0) is still satisfied
--                        only by authenticated_at, which only a forced leg
--                        writes, so a browser that drops reauth=1 cannot pass
--                        one off as the other. NULL on every row before this
--                        step, read as authenticated_at (or unknown).
--   provider_session_id  the identity provider's session id for the sign-in
--                        (the WorkOS access token's `sid` claim), so the
--                        portal's sign-out can send the browser through the
--                        provider's session logout. An opaque identifier the
--                        provider minted, not a credential: it cannot sign
--                        anyone in, it only names the session to end. NULL
--                        for a dev-auth session and every row before this
--                        step (sign-out then ends the portal session only, as
--                        before).
--
-- No backfill, no new GRANT: the browser_sessions grants are table-level
-- (0015 sbci_api SELECT, INSERT, UPDATE; 0006 sbci_defs SELECT) and cover the
-- new columns.

SET LOCAL lock_timeout = '5s';

ALTER TABLE browser_sessions ADD COLUMN signed_in_at timestamptz;

ALTER TABLE browser_sessions ADD COLUMN provider_session_id text;
-- NOT VALID (migcheck add-column-inline-constraint): the check binds every
-- write from here on; the rows before this step are all NULL, so nothing is
-- left for a later VALIDATE to prove.
ALTER TABLE browser_sessions
    ADD CONSTRAINT browser_sessions_provider_session_id_check
    CHECK (provider_session_id IS NULL OR (length(provider_session_id) BETWEEN 1 AND 128)) NOT VALID;

COMMENT ON COLUMN browser_sessions.signed_in_at IS
    'When the person last actively authenticated for the session (AuthKit auth_time, else decided from the AuthKit session id; moved by a portal step-up); the platform OIDC issuer''s auth_time. NULL when unknown. A forced sign-in''s time is authenticated_at.';

COMMENT ON COLUMN browser_sessions.provider_session_id IS
    'The identity provider''s session id for the sign-in (WorkOS sid), used to end that session on sign-out; NULL for dev-auth and older rows.';
