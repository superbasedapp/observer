-- 0167_portal_earlier_provider_sessions.sql - a portal step-up keeps the
-- identity provider sessions a browser session held before it, with the
-- sign-in time each was recorded with (release v1.49.0, round 2, lane auth;
-- docs/security.md STEPUP-3, tracker RV2-AU-3).
--
-- step: expand
--
-- WHY. 0166 gave browser_sessions one provider_session_id (the WorkOS `sid`),
-- and a completed portal step-up (a forced AuthKit leg) replaced it with the
-- step-up's `sid`. The earlier `sid` was then forgotten by that row, so a
-- later ordinary sign-in AuthKit answered silently from the earlier session
-- could read as a new session (signed in now) when the access token carried
-- no auth_time. The step-up now also moves signed_in_at (RV2-AU-6), so the
-- earlier session's own time has to be kept beside it, or a silent reuse of
-- the earlier session would inherit the step-up's time.
--
--   earlier_provider_sessions  a JSON array of {"sid": <text>,
--                              "signed_in_at": <RFC 3339 or null>}, the
--                              provider sessions this browser session held
--                              before its current provider_session_id, newest
--                              last, at most 8 (the store keeps the newest).
--                              Opaque identifiers the provider minted, not
--                              credentials (as 0166's provider_session_id).
--                              Read only by the sign-in time fallback
--                              (store.signInTimeRules), which a token carrying
--                              auth_time never reaches.
--
-- No backfill (every existing row starts empty, as before this step), no new
-- GRANT: the browser_sessions grants are table-level (0015 sbci_api SELECT,
-- INSERT, UPDATE; 0006 sbci_defs SELECT). A constant default adds the column
-- without rewriting the table.

SET LOCAL lock_timeout = '5s';

ALTER TABLE browser_sessions ADD COLUMN earlier_provider_sessions jsonb NOT NULL DEFAULT '[]'::jsonb;
-- NOT VALID (migcheck add-column-inline-constraint): the check binds every
-- write from here on; every row before this step holds the default '[]', so
-- nothing is left for a later VALIDATE to prove.
ALTER TABLE browser_sessions
    ADD CONSTRAINT browser_sessions_earlier_provider_sessions_check
    CHECK (jsonb_typeof(earlier_provider_sessions) = 'array'
           AND jsonb_array_length(earlier_provider_sessions) <= 8) NOT VALID;

COMMENT ON COLUMN browser_sessions.earlier_provider_sessions IS
    'Provider sessions (WorkOS sid) this browser session held before provider_session_id, each with its signed_in_at; newest last, at most 8. Read by the sign-in time fallback only.';
