-- F006_telemetry_link_view.sql - linked machines and view tokens on the
-- anonymous telemetry lane (F001), ported from observer_reporter migrations
-- 0007 (link groups, 2026-12-03) and 0008 (view tokens, T27, 2026-12-09), and
-- the staff console's read-only access to the lane (cloud telemetry parity,
-- 2026-12-11). Written as F005 on the fork; renumbered F006 at the v1.49.2
-- merge, because F005 (telemetry_install_rls) shipped in v1.49.1, and made to
-- run under F005's row-level security there.
--
-- step: contract
--
-- Contract label: the REVOKEs of PUBLIC's default privileges on the new
-- tables and functions (migcheck's revoke rule), and CREATE OR REPLACE of the
-- functions so the step stays idempotent. Everything here is new in this
-- step except the policies it adds to F005's tables, and those only add rows
-- under the two new contexts and for sbci_staff, which no running release
-- sets or uses: a v1.49.1 server running beside this step sees exactly the
-- rows it saw, so nothing loses a privilege or a row it uses.
--
-- LINK GROUPS
--
--   A link group is a set of anonymous telemetry installs one person linked
--   with a link code (sbl-XXXXX-XXXXX-XXXXX-XXXXX, 100 random bits). Only
--   sha256("sbo-link.v1\n" + code) is stored. The code lets another install
--   join (that install still proves its own device key) and lets a browser
--   read the group's per-machine usage summaries on /machines/ (platform,
--   client version, first and last seen, and 30-day counts of sessions,
--   session hours, tokens, tool calls, prompt cycles and errors). It grants
--   nothing else. An install is in at most one group; the last member out
--   deletes the group. Removing a member replaces the group's code in the
--   same transaction, so the removed install cannot rejoin with the code it
--   knew.
--
-- VIEW TOKENS
--
--   A view token (sbv- + 52 Crockford base32, 256 random bits) is minted by
--   an install over the device lane, so only the machine itself can make
--   one. It is read-only, expires (5 minutes to 30 days) and can be revoked
--   by the install that made it, or by its own bearer (sign out). Only
--   sha256("sbo-view.v1\n" + token) is stored. Its scope is fixed when it is
--   made: "install" (the minting install) or "group" (the link group the
--   minting install was in, stored as group_id: the members that had joined
--   it by the token's created_at). A group token shows those members only
--   while the minting install is still a member from before that time; once
--   it leaves, or is removed, the token narrows to the minting install. A
--   machine that joins (or rejoins) later is never in an older token.
--
--   telemetry_view_scope(token_hash, at) is the only way the user-facing
--   queries (internal/cloudserver/store/telemetry_user.go) learn which
--   installs they may read: every one filters by install_id IN (that
--   function) with the token's hash as a bound parameter. It returns nothing
--   for an unknown, revoked or expired token, or when the minting install was
--   revoked, and never returns a revoked member. The time it judges expiry
--   at is never earlier than the database's clock (GREATEST(at, now())), so
--   a caller cannot revive an expired token by passing an old time.
--
-- ROW-LEVEL SECURITY (F005 holds; this step adds to it)
--
--   F005 puts the six F001 tables under FORCE row-level security keyed by
--   the signed install context (sbci_current_telemetry_install()). This
--   step keeps that and adds two more signed, per-transaction contexts of
--   their own kinds (internal/tenantctx), checked the way F005 checks the
--   install's:
--
--     sbci.telemetry_view  KindTelemetryView: a view token's stored hash,
--                          checked by sbci_current_telemetry_view(). The
--                          store sets it only after hashing the token the
--                          bearer presented.
--     sbci.telemetry_link  KindTelemetryLink: a link group id, checked by
--                          sbci_current_telemetry_link(). The store sets it
--                          only for the group a link code matched or the
--                          group the caller's own install is a member of.
--
--   What each context opens (FOR SELECT unless named):
--     installs, batches, events  +view: the installs telemetry_view_scope
--                                returns for the token now; +link: the
--                                group's members
--     telemetry_view_tokens      install: the install's own tokens (ALL);
--                                a view context opens none of them (a
--                                bearer reaches its own token only through
--                                the definers below)
--     telemetry_link_members     install: the install's own membership
--                                (SELECT, DELETE); install AND link: adding
--                                or moving the install's own membership into
--                                the group of the link context (INSERT,
--                                UPDATE); link: the group's members (SELECT,
--                                DELETE)
--     telemetry_link_groups      link: the group's row (ALL)
--   Nothing opens a write across installs: a view context reads only, and a
--   link context may change only its group's row and remove one of its
--   members. A membership row can be written only with both the install's
--   own context and the context of the group it names. A missing, forged or
--   expired context opens nothing.
--
--   Cross-install paths are SECURITY DEFINER functions owned by sbci_defs
--   (BYPASSRLS), executable by the serve role and the shared role only, the
--   F005 pattern:
--     telemetry_view_scope(hash, at)        the installs a token may read
--     sbci_telemetry_view_token(hash, at)   the bearer lookup of a view token
--     sbci_touch_telemetry_view_token(hash, at)
--                                           the bearer's last-use stamp
--     sbci_revoke_telemetry_view_token(hash, at)
--                                           the bearer's sign-out
--     sbci_telemetry_link_group(code_hash)  the group a link code names
--     sbci_sweep_telemetry_links(now)       the retention pass over view
--                                           tokens and empty groups; never
--                                           later than the database's clock
--   The deletion matrix classifies the tables as "excluded"; an install's
--   DELETE /v1/telemetry/me removes its rows.
--
-- STAFF READS
--
--   The staff console's Telemetry screen (GET /staff/api/telemetry/*) runs
--   as sbci_staff in a READ ONLY transaction. sbci_staff gets SELECT on the
--   lane's usage columns only: never a device public key, thumbprint,
--   deep-disclosure digest, token, code or view-token hash, and nothing on
--   telemetry_tokens, telemetry_pop_replay or telemetry_view_tokens. Its
--   policy is USING (true) on five of the six tables it reads and USING (NOT
--   deep_only) on telemetry_events: staff reads every install's usage
--   telemetry (event names, times, counts, tool and model names, error
--   classes) but never an event the install sent only under deep disclosure
--   (the one that carries a truncated command line). The column grants and
--   that policy are what keep it to those (sbci_staff is NOBYPASSRLS, so
--   without a policy it would read no row).

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS telemetry_link_groups (
    group_id     uuid        PRIMARY KEY,
    code_hash    text        NOT NULL UNIQUE CHECK (code_hash ~ '^[0-9a-f]{64}$'),
    created_at   timestamptz NOT NULL DEFAULT now(),
    code_set_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS telemetry_link_members (
    install_id  text        PRIMARY KEY REFERENCES telemetry_installs(install_id) ON DELETE CASCADE,
    group_id    uuid        NOT NULL REFERENCES telemetry_link_groups(group_id) ON DELETE CASCADE,
    joined_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS telemetry_link_members_group_idx ON telemetry_link_members (group_id);

-- group_id is the group a "group" token was made for (NULL for an install
-- token, and for a group token made while the install was in no group). No
-- foreign key: when the group goes, the token simply finds no members.
CREATE TABLE IF NOT EXISTS telemetry_view_tokens (
    token_hash   text        PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    install_id   text        NOT NULL REFERENCES telemetry_installs(install_id) ON DELETE CASCADE,
    scope        text        NOT NULL CHECK (scope IN ('install', 'group')),
    group_id     uuid,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz,
    last_used_at timestamptz,
    CHECK (expires_at > created_at),
    CHECK (scope = 'group' OR group_id IS NULL)
);
CREATE INDEX IF NOT EXISTS telemetry_view_tokens_install_idx ON telemetry_view_tokens (install_id);
CREATE INDEX IF NOT EXISTS telemetry_view_tokens_expiry_idx  ON telemetry_view_tokens (expires_at);

-- The installs a view token may read at p_at (judged no earlier than the
-- database's clock): SECURITY DEFINER, so the policies below can call it
-- without recursing into their own tables' row-level security. A group
-- token reads the members of its own group that joined by the token's
-- created_at, and only while its minting install is still such a member.
CREATE OR REPLACE FUNCTION telemetry_view_scope(p_hash text, p_at timestamptz)
RETURNS TABLE (install_id text)
LANGUAGE sql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    WITH tok AS (
        SELECT t.install_id, t.scope, t.group_id, t.created_at
          FROM public.telemetry_view_tokens t
          JOIN public.telemetry_installs i ON i.install_id = t.install_id
         WHERE t.token_hash = p_hash
           AND t.revoked_at IS NULL
           AND t.expires_at > GREATEST(p_at, now())
           AND i.revoked_at IS NULL
    )
    SELECT tok.install_id FROM tok
    UNION
    SELECT m2.install_id
      FROM tok
      JOIN public.telemetry_link_members m1
        ON m1.install_id = tok.install_id AND m1.group_id = tok.group_id AND m1.joined_at <= tok.created_at
      JOIN public.telemetry_link_members m2
        ON m2.group_id = tok.group_id AND m2.joined_at <= tok.created_at
      JOIN public.telemetry_installs i2 ON i2.install_id = m2.install_id
     WHERE tok.scope = 'group' AND i2.revoked_at IS NULL
$$;
ALTER FUNCTION telemetry_view_scope(text, timestamptz) OWNER TO sbci_defs;

-- Grants: the lane runs as sbci_api (serve) or sbci_app (shared/dev), as F001.
GRANT SELECT, INSERT, UPDATE, DELETE ON
    telemetry_link_groups, telemetry_link_members, telemetry_view_tokens
TO sbci_api, sbci_app;
REVOKE ALL ON
    telemetry_link_groups, telemetry_link_members, telemetry_view_tokens
FROM PUBLIC, sbci_worker, sbci_aggregator;
REVOKE ALL ON FUNCTION telemetry_view_scope(text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION telemetry_view_scope(text, timestamptz) TO sbci_api, sbci_app;
GRANT SELECT ON telemetry_view_tokens, telemetry_link_members TO sbci_defs;

-- The staff console's read-only view (content-free columns only).
GRANT SELECT (install_id, tier, created_at, last_seen_at, revoked_at) ON telemetry_installs TO sbci_staff;
GRANT SELECT (batch_uuid, install_id, contract_version, client_version, os, arch, event_count, received_at)
    ON telemetry_batches TO sbci_staff;
GRANT SELECT (id, install_id, batch_uuid, seq, event, event_ts, deep_only, fields, received_at)
    ON telemetry_events TO sbci_staff;
GRANT SELECT (id, install_id, reason, body_bytes, received_at) ON telemetry_quarantine TO sbci_staff;
GRANT SELECT (group_id, created_at, code_set_at) ON telemetry_link_groups TO sbci_staff;
GRANT SELECT (install_id, group_id, joined_at) ON telemetry_link_members TO sbci_staff;

-- The two context checks: F005's install check under each kind's domain and
-- subject shape. NULL when the setting is unset, empty, malformed, expired
-- or signed by no live key.
CREATE OR REPLACE FUNCTION sbci_current_telemetry_view()
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $f$
DECLARE
    tok   text := current_setting('sbci.telemetry_view', true);
    parts text[];
    msg   bytea;
    want  bytea;
    k     record;
BEGIN
    IF tok IS NULL OR length(tok) > 512 THEN
        RETURN NULL;
    END IF;
    parts := regexp_match(tok, '^([0-9a-f]{64})\.([0-9]{1,18})\.([0-9a-f]{64})$');
    IF parts IS NULL THEN
        RETURN NULL;
    END IF;
    IF parts[2]::bigint <= floor(extract(epoch FROM now()))::bigint THEN
        RETURN NULL;
    END IF;
    msg := convert_to('sbci-telemetry-view-v1' || chr(10) || parts[1] || '.' || parts[2], 'UTF8');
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

ALTER FUNCTION sbci_current_telemetry_view() OWNER TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_current_telemetry_view() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_current_telemetry_view() TO sbci_api, sbci_app;

CREATE OR REPLACE FUNCTION sbci_current_telemetry_link()
RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $f$
DECLARE
    tok   text := current_setting('sbci.telemetry_link', true);
    parts text[];
    msg   bytea;
    want  bytea;
    k     record;
BEGIN
    IF tok IS NULL OR length(tok) > 512 THEN
        RETURN NULL;
    END IF;
    parts := regexp_match(tok,
        '^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([0-9]{1,18})\.([0-9a-f]{64})$');
    IF parts IS NULL THEN
        RETURN NULL;
    END IF;
    IF parts[2]::bigint <= floor(extract(epoch FROM now()))::bigint THEN
        RETURN NULL;
    END IF;
    msg := convert_to('sbci-telemetry-link-v1' || chr(10) || parts[1] || '.' || parts[2], 'UTF8');
    want := sha256(decode(parts[3], 'hex'));
    FOR k IN
        SELECT inner_key, outer_key FROM public.sbci_tenant_context_keys
         WHERE not_after IS NULL OR not_after > now()
    LOOP
        IF sha256(sha256(k.outer_key || sha256(k.inner_key || msg))) = want THEN
            RETURN parts[1]::uuid;
        END IF;
    END LOOP;
    RETURN NULL;
END
$f$;

ALTER FUNCTION sbci_current_telemetry_link() OWNER TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_current_telemetry_link() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_current_telemetry_link() TO sbci_api, sbci_app;

-- serve and staff serve read the fork ledger at boot as their own roles and
-- refuse to start while an embedded fork step is missing from it
-- (db.MissingForkSteps). Before this step they cannot read it, which they
-- refuse the same way.
GRANT SELECT ON sbci_fork_migrations TO sbci_api, sbci_app, sbci_staff;

-- F005's install policies are TO PUBLIC, so PostgreSQL evaluates them for
-- sbci_staff's reads too; the staff role needs the check it calls (it
-- cannot mint a context, so the check returns NULL for it).
GRANT EXECUTE ON FUNCTION sbci_current_telemetry_install() TO sbci_staff;

-- Row-level security on the three new tables, and the added policies on
-- F005's tables. Every policy is dropped first so the step stays idempotent.
DO $rls$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['telemetry_link_groups', 'telemetry_link_members', 'telemetry_view_tokens'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    END LOOP;

    -- An install's own view tokens: F005's shape.
    DROP POLICY IF EXISTS telemetry_view_tokens_install ON telemetry_view_tokens;
    CREATE POLICY telemetry_view_tokens_install ON telemetry_view_tokens
        USING (install_id = sbci_current_telemetry_install())
        WITH CHECK (install_id = sbci_current_telemetry_install());

    -- An install's own membership: read it and leave under the install
    -- context; add it or move it only into the group of the link context
    -- too (the group a code matched, or the one the install is creating).
    DROP POLICY IF EXISTS telemetry_link_members_install ON telemetry_link_members;
    DROP POLICY IF EXISTS telemetry_link_members_install_read ON telemetry_link_members;
    CREATE POLICY telemetry_link_members_install_read ON telemetry_link_members
        FOR SELECT TO sbci_api, sbci_app
        USING (install_id = sbci_current_telemetry_install());
    DROP POLICY IF EXISTS telemetry_link_members_install_leave ON telemetry_link_members;
    CREATE POLICY telemetry_link_members_install_leave ON telemetry_link_members
        FOR DELETE TO sbci_api, sbci_app
        USING (install_id = sbci_current_telemetry_install());
    DROP POLICY IF EXISTS telemetry_link_members_install_join ON telemetry_link_members;
    CREATE POLICY telemetry_link_members_install_join ON telemetry_link_members
        FOR INSERT TO sbci_api, sbci_app
        WITH CHECK (install_id = sbci_current_telemetry_install() AND group_id = sbci_current_telemetry_link());
    DROP POLICY IF EXISTS telemetry_link_members_install_move ON telemetry_link_members;
    CREATE POLICY telemetry_link_members_install_move ON telemetry_link_members
        FOR UPDATE TO sbci_api, sbci_app
        USING (install_id = sbci_current_telemetry_install())
        WITH CHECK (install_id = sbci_current_telemetry_install() AND group_id = sbci_current_telemetry_link());

    -- A link group's members, to read and to remove (never to add: a
    -- member is added only under its own install context).
    DROP POLICY IF EXISTS telemetry_link_members_link_read ON telemetry_link_members;
    CREATE POLICY telemetry_link_members_link_read ON telemetry_link_members
        FOR SELECT TO sbci_api, sbci_app
        USING (group_id = sbci_current_telemetry_link());
    DROP POLICY IF EXISTS telemetry_link_members_link_remove ON telemetry_link_members;
    CREATE POLICY telemetry_link_members_link_remove ON telemetry_link_members
        FOR DELETE TO sbci_api, sbci_app
        USING (group_id = sbci_current_telemetry_link());

    -- A link group's own row.
    DROP POLICY IF EXISTS telemetry_link_groups_link ON telemetry_link_groups;
    CREATE POLICY telemetry_link_groups_link ON telemetry_link_groups
        TO sbci_api, sbci_app
        USING (group_id = sbci_current_telemetry_link())
        WITH CHECK (group_id = sbci_current_telemetry_link());

    -- Reads by view token and by link group on the tables that carry an
    -- install's telemetry.
    FOREACH t IN ARRAY ARRAY['telemetry_installs', 'telemetry_batches', 'telemetry_events'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', t || '_view', t);
        EXECUTE format(
            'CREATE POLICY %I ON %I FOR SELECT TO sbci_api, sbci_app USING (install_id IN '
            || '(SELECT s.install_id FROM telemetry_view_scope(sbci_current_telemetry_view(), now()) s))',
            t || '_view', t);
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', t || '_link', t);
        EXECUTE format(
            'CREATE POLICY %I ON %I FOR SELECT TO sbci_api, sbci_app USING (install_id IN '
            || '(SELECT m.install_id FROM telemetry_link_members m WHERE m.group_id = sbci_current_telemetry_link()))',
            t || '_link', t);
    END LOOP;

    -- The staff console reads every row of five of the six tables it has
    -- column grants on, and every event but the deep-disclosure ones.
    FOREACH t IN ARRAY ARRAY[
        'telemetry_installs', 'telemetry_batches', 'telemetry_quarantine',
        'telemetry_link_groups', 'telemetry_link_members'
    ] LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', t || '_staff', t);
        EXECUTE format('CREATE POLICY %I ON %I FOR SELECT TO sbci_staff USING (true)', t || '_staff', t);
    END LOOP;
    DROP POLICY IF EXISTS telemetry_events_staff ON telemetry_events;
    CREATE POLICY telemetry_events_staff ON telemetry_events
        FOR SELECT TO sbci_staff USING (NOT deep_only);
END
$rls$;

-- The bearer lookup of a view token: the minting install, the token's scope,
-- when it was made, its expiry and last use, for a live token of a live
-- install at p_at (judged no earlier than the database's clock). Reads no
-- event and names no other install.
CREATE OR REPLACE FUNCTION sbci_telemetry_view_token(p_hash text, p_at timestamptz)
RETURNS TABLE (install_id text, scope text, created_at timestamptz, expires_at timestamptz, last_used_at timestamptz)
LANGUAGE plpgsql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN QUERY
    SELECT t.install_id, t.scope, t.created_at, t.expires_at, t.last_used_at
      FROM public.telemetry_view_tokens t
      JOIN public.telemetry_installs i ON i.install_id = t.install_id
     WHERE t.token_hash = p_hash AND t.revoked_at IS NULL AND t.expires_at > GREATEST(p_at, now())
       AND i.revoked_at IS NULL;
END$$;

ALTER FUNCTION sbci_telemetry_view_token(text, timestamptz) OWNER TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_telemetry_view_token(text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_telemetry_view_token(text, timestamptz) TO sbci_api, sbci_app;

-- The bearer's last-use stamp: at most one write a minute per token, at the
-- earlier of p_at and the database's clock, on a live token only. A view
-- token's requests run under the view context alone, which opens no token
-- row, so this is the one write a bearer makes.
CREATE OR REPLACE FUNCTION sbci_touch_telemetry_view_token(p_hash text, p_at timestamptz)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_at timestamptz := LEAST(p_at, clock_timestamp());
BEGIN
    UPDATE public.telemetry_view_tokens t SET last_used_at = v_at
     WHERE t.token_hash = p_hash AND t.revoked_at IS NULL AND t.expires_at > v_at
       AND (t.last_used_at IS NULL OR t.last_used_at < v_at - interval '1 minute');
END$$;

ALTER FUNCTION sbci_touch_telemetry_view_token(text, timestamptz) OWNER TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_touch_telemetry_view_token(text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_touch_telemetry_view_token(text, timestamptz) TO sbci_api, sbci_app;

-- The bearer's sign-out: revokes the token whose hash the bearer presented
-- (never another), at the earlier of p_at and the database's clock. True
-- when it revoked a live token.
CREATE OR REPLACE FUNCTION sbci_revoke_telemetry_view_token(p_hash text, p_at timestamptz)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    n bigint;
BEGIN
    UPDATE public.telemetry_view_tokens t SET revoked_at = LEAST(p_at, clock_timestamp())
     WHERE t.token_hash = p_hash AND t.revoked_at IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n > 0;
END$$;

ALTER FUNCTION sbci_revoke_telemetry_view_token(text, timestamptz) OWNER TO sbci_defs;
GRANT UPDATE (last_used_at, revoked_at) ON telemetry_view_tokens TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_revoke_telemetry_view_token(text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_revoke_telemetry_view_token(text, timestamptz) TO sbci_api, sbci_app;

-- The group a link code's hash names (the join and the web page).
CREATE OR REPLACE FUNCTION sbci_telemetry_link_group(p_code_hash text)
RETURNS TABLE (group_id uuid, code_set_at timestamptz)
LANGUAGE plpgsql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN QUERY
    SELECT g.group_id, g.code_set_at FROM public.telemetry_link_groups g WHERE g.code_hash = p_code_hash;
END$$;

ALTER FUNCTION sbci_telemetry_link_group(text) OWNER TO sbci_defs;
GRANT SELECT ON telemetry_link_groups TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_telemetry_link_group(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_telemetry_link_group(text) TO sbci_api, sbci_app;

-- The retention of this step's tables (store.SweepTelemetry): view tokens a
-- week past their expiry or revocation, and link groups left with no member.
-- The pass runs on the earlier of p_now and the database's clock, so a caller
-- cannot sweep the future. Each empty group is locked first, skipping one a
-- join holds, and checked again by a statement of its own (a fresh snapshot
-- in READ COMMITTED), so a join that committed meanwhile keeps its group
-- and its new member; a join that comes later waits on the row and then
-- finds the group gone.
CREATE OR REPLACE FUNCTION sbci_sweep_telemetry_links(p_now timestamptz)
RETURNS TABLE (view_tokens bigint, empty_groups bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_now timestamptz := LEAST(p_now, clock_timestamp());
    g     uuid;
    n     bigint;
BEGIN
    DELETE FROM public.telemetry_view_tokens t
     WHERE t.expires_at < v_now - interval '7 days' OR t.revoked_at < v_now - interval '7 days';
    GET DIAGNOSTICS view_tokens = ROW_COUNT;
    empty_groups := 0;
    FOR g IN
        SELECT e.group_id FROM public.telemetry_link_groups e
         WHERE e.created_at < v_now
           AND NOT EXISTS (SELECT 1 FROM public.telemetry_link_members m WHERE m.group_id = e.group_id)
    LOOP
        PERFORM 1 FROM public.telemetry_link_groups l WHERE l.group_id = g FOR UPDATE SKIP LOCKED;
        CONTINUE WHEN NOT FOUND;
        DELETE FROM public.telemetry_link_groups d
         WHERE d.group_id = g
           AND NOT EXISTS (SELECT 1 FROM public.telemetry_link_members m WHERE m.group_id = d.group_id);
        GET DIAGNOSTICS n = ROW_COUNT;
        empty_groups := empty_groups + n;
    END LOOP;
    RETURN NEXT;
END$$;

ALTER FUNCTION sbci_sweep_telemetry_links(timestamptz) OWNER TO sbci_defs;
GRANT DELETE ON telemetry_view_tokens, telemetry_link_groups TO sbci_defs;
-- FOR UPDATE needs an UPDATE privilege; the sweep writes no group column.
GRANT UPDATE (code_set_at) ON telemetry_link_groups TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_sweep_telemetry_links(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_sweep_telemetry_links(timestamptz) TO sbci_api, sbci_app;
