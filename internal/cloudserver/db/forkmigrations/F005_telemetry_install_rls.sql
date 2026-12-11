-- F005_telemetry_install_rls.sql - row-level security and least-privilege
-- grants on the six telemetry tables F001 created (v1.49.1 fork-merge lead
-- ruling B7, 2026-12-10: "the same RLS and least-privilege grants as other
-- cloud tenant tables").
--
-- step: contract
--
-- Contract: the step revokes the broad DML F001 granted (migcheck's revoke
-- rule) and enables row-level security on tables a running release writes.
-- No deployed release runs the telemetry lane (F001 has reached no deployed
-- cloud database), and the v1.49.1 server that ships this step runs every
-- telemetry statement under the context below, so nothing that runs loses a
-- privilege it uses.
--
-- WHY A KIND OF ITS OWN. A telemetry install has no account, so its rows
-- cannot ride the account context (sbci_current_account(), 0067). They get
-- the same mechanism under a kind of their own (internal/tenantctx
-- KindTelemetryInstall): a per-transaction token "<install>.<expiry>.<mac>"
-- in the setting sbci.telemetry_install, the MAC an HMAC-SHA256 under the
-- service's tenant-context key (the same keys sbci_current_account() reads)
-- of the domain "sbci-telemetry-install-v1\n" then "<install>.<expiry>". The
-- domain differs from the account kind's, so an account token never opens an
-- install's rows nor the reverse. A missing, forged or expired context
-- matches no row (missing-context deny), as for every account table.
--
-- WHAT RUNS WITHOUT AN INSTALL CONTEXT. Three paths are cross-install by
-- nature, so each is a SECURITY DEFINER function owned by sbci_defs
-- (BYPASSRLS) and executable by the serve role and the shared role only, the
-- sbci_introspect_token / sbci_sweep_expired_relay_frames pattern:
--   sbci_introspect_telemetry_token(hash)  the bearer lookup (the install is
--                                          not known until the token names it)
--   sbci_telemetry_installs_since(ts)      the global first-sight install cap
--                                          (a count, no row)
--   sbci_sweep_telemetry(now)              the retention pass across installs;
--                                          it never runs on a time later than
--                                          the database's own clock
-- Every other telemetry statement runs under the install's own context
-- (store.WithTelemetryInstall).
--
-- The worker and the aggregator hold nothing on these tables (F001 revoked
-- them); neither does PUBLIC.

SET LOCAL lock_timeout = '5s';

-- The install-context check: the account check of 0067 under the telemetry
-- kind's domain and subject shape. NULL when the setting is unset, empty,
-- malformed, expired or signed by no live key.
CREATE OR REPLACE FUNCTION sbci_current_telemetry_install()
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $f$
DECLARE
    tok   text := current_setting('sbci.telemetry_install', true);
    parts text[];
    msg   bytea;
    want  bytea;
    k     record;
BEGIN
    IF tok IS NULL OR length(tok) > 512 THEN
        RETURN NULL;
    END IF;
    parts := regexp_match(tok, '^(inst-[0-9a-f]{12})\.([0-9]{1,18})\.([0-9a-f]{64})$');
    IF parts IS NULL THEN
        RETURN NULL;
    END IF;
    IF parts[2]::bigint <= floor(extract(epoch FROM now()))::bigint THEN
        RETURN NULL;
    END IF;
    msg := convert_to('sbci-telemetry-install-v1' || chr(10) || parts[1] || '.' || parts[2], 'UTF8');
    want := sha256(decode(parts[3], 'hex'));
    FOR k IN
        SELECT inner_key, outer_key FROM public.sbci_tenant_context_keys
         WHERE not_after IS NULL OR not_after > now()
    LOOP
        IF sha256(sha256(k.outer_key || sha256(k.inner_key || msg))) = want THEN
            RETURN parts[1];
        END IF;
    END LOOP;
    RETURN NULL;
END
$f$;

ALTER FUNCTION sbci_current_telemetry_install() OWNER TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_current_telemetry_install() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_current_telemetry_install() TO sbci_api, sbci_app;

-- Row-level security: ENABLE + FORCE and the one install policy on each
-- table, exactly the account tables' shape with the install kind's check.
DO $rls$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'telemetry_installs', 'telemetry_tokens', 'telemetry_pop_replay',
        'telemetry_batches', 'telemetry_events', 'telemetry_quarantine'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', t || '_install', t);
        EXECUTE format(
            'CREATE POLICY %I ON %I USING (install_id = sbci_current_telemetry_install()) '
            || 'WITH CHECK (install_id = sbci_current_telemetry_install())',
            t || '_install', t);
    END LOOP;
END
$rls$;

-- Least privilege: drop F001's full DML, then grant each role exactly the
-- verbs the store's statements use (internal/cloudserver/store/telemetry.go).
-- sbci_api runs the lane; sbci_app is the shared/admin and test role.
REVOKE ALL ON
    telemetry_installs, telemetry_tokens, telemetry_pop_replay,
    telemetry_batches, telemetry_events, telemetry_quarantine
FROM sbci_api, sbci_app, PUBLIC;
REVOKE ALL ON SEQUENCE telemetry_events_id_seq, telemetry_quarantine_id_seq
FROM sbci_api, sbci_app, PUBLIC;

-- exchange (lookup, first-sight create), tier, last seen, revoke, self view,
-- self delete
GRANT SELECT, INSERT, UPDATE, DELETE ON telemetry_installs TO sbci_api, sbci_app;
-- mint, revoke, self delete (the bearer lookup is the definer)
GRANT SELECT, INSERT, UPDATE, DELETE ON telemetry_tokens TO sbci_api, sbci_app;
-- the jti upsert (ON CONFLICT DO UPDATE reads the row), self delete
GRANT SELECT, INSERT, UPDATE, DELETE ON telemetry_pop_replay TO sbci_api, sbci_app;
-- ingest and its duplicate check, self view, self delete; never updated
GRANT SELECT, INSERT, DELETE ON telemetry_batches TO sbci_api, sbci_app;
-- ingest, self view and export, tier-lowering purge, self delete; never updated
GRANT SELECT, INSERT, DELETE ON telemetry_events TO sbci_api, sbci_app;
-- the refusal record, the self view's count, self delete; never updated
GRANT SELECT, INSERT, DELETE ON telemetry_quarantine TO sbci_api, sbci_app;
GRANT USAGE ON SEQUENCE telemetry_events_id_seq, telemetry_quarantine_id_seq TO sbci_api, sbci_app;

-- The bearer lookup: the install a token hash names, with both revocation
-- times, for the ingest route's authentication. Reads no event.
CREATE OR REPLACE FUNCTION sbci_introspect_telemetry_token(p_token_hash text)
RETURNS TABLE (
    install_id         text,
    public_key         bytea,
    thumbprint         text,
    tier               text,
    deep_digest        text,
    expires_at         timestamptz,
    token_revoked_at   timestamptz,
    install_revoked_at timestamptz
)
LANGUAGE plpgsql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN QUERY
    SELECT i.install_id, i.public_key, i.thumbprint, i.tier, i.deep_digest,
           t.expires_at, t.revoked_at, i.revoked_at
      FROM public.telemetry_tokens t
      JOIN public.telemetry_installs i ON i.install_id = t.install_id
     WHERE t.token_hash = p_token_hash;
END$$;

ALTER FUNCTION sbci_introspect_telemetry_token(text) OWNER TO sbci_defs;
GRANT SELECT ON telemetry_tokens, telemetry_installs TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_introspect_telemetry_token(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_introspect_telemetry_token(text) TO sbci_api, sbci_app;

-- The global first-sight cap: how many installs were created after p_since.
-- A count only; no install id leaves the function.
CREATE OR REPLACE FUNCTION sbci_telemetry_installs_since(p_since timestamptz)
RETURNS bigint
LANGUAGE plpgsql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_n bigint;
BEGIN
    SELECT count(*) INTO v_n FROM public.telemetry_installs WHERE created_at > p_since;
    RETURN v_n;
END$$;

ALTER FUNCTION sbci_telemetry_installs_since(timestamptz) OWNER TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_telemetry_installs_since(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_telemetry_installs_since(timestamptz) TO sbci_api, sbci_app;

-- The lane's retention across installs (store.SweepTelemetry; the store's
-- Telemetry*Retention constants name the same windows): tokens a day past
-- expiry, replay rows past expiry, events past 730 days, deep-only events
-- past 90 days, emptied batches past 90 days, quarantine past 30 days, and
-- installs that never uploaded within 7 days of creation. The pass runs on
-- the earlier of p_now and the database's clock, so a caller cannot sweep
-- the future.
CREATE OR REPLACE FUNCTION sbci_sweep_telemetry(p_now timestamptz)
RETURNS TABLE (
    tokens        bigint,
    replay        bigint,
    events        bigint,
    deep_events   bigint,
    batches       bigint,
    quarantine    bigint,
    idle_installs bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_now timestamptz := LEAST(p_now, clock_timestamp());
BEGIN
    DELETE FROM public.telemetry_tokens WHERE public.telemetry_tokens.expires_at < v_now - interval '24 hours';
    GET DIAGNOSTICS tokens = ROW_COUNT;
    DELETE FROM public.telemetry_pop_replay WHERE public.telemetry_pop_replay.expires_at < v_now;
    GET DIAGNOSTICS replay = ROW_COUNT;
    DELETE FROM public.telemetry_events WHERE received_at < v_now - interval '730 days';
    GET DIAGNOSTICS events = ROW_COUNT;
    DELETE FROM public.telemetry_events WHERE deep_only AND received_at < v_now - interval '90 days';
    GET DIAGNOSTICS deep_events = ROW_COUNT;
    DELETE FROM public.telemetry_batches b
     WHERE b.received_at < v_now - interval '90 days'
       AND NOT EXISTS (SELECT 1 FROM public.telemetry_events e WHERE e.batch_uuid = b.batch_uuid);
    GET DIAGNOSTICS batches = ROW_COUNT;
    DELETE FROM public.telemetry_quarantine WHERE received_at < v_now - interval '30 days';
    GET DIAGNOSTICS quarantine = ROW_COUNT;
    DELETE FROM public.telemetry_installs i
     WHERE i.created_at < v_now - interval '7 days'
       AND NOT EXISTS (SELECT 1 FROM public.telemetry_batches b WHERE b.install_id = i.install_id);
    GET DIAGNOSTICS idle_installs = ROW_COUNT;
    RETURN NEXT;
END$$;

ALTER FUNCTION sbci_sweep_telemetry(timestamptz) OWNER TO sbci_defs;
GRANT SELECT, DELETE ON
    telemetry_installs, telemetry_tokens, telemetry_pop_replay,
    telemetry_batches, telemetry_events, telemetry_quarantine
TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_sweep_telemetry(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_sweep_telemetry(timestamptz) TO sbci_api, sbci_app;
