-- F004_staff_deletion_resume.sql - the staff console's deletion twins (T18.3b,
-- Rahul 2026-12-07: "anything that we do on console, we should also be able
-- to do via the web UI"): the dry run of one org's deletion and the resume
-- of a blocked one, on the staff Deletions screen.
--
-- step: contract
--
-- Contract label: the REVOKE of PUBLIC's default EXECUTE on the two new
-- definers (migcheck's revoke rule, the 0133 pattern). Both functions are
-- new in this step and the column grants only add, so no running release
-- can hold or lose a privilege; the label is the rule's, not a real
-- contraction.
--
-- WHY. The staff process acts as sbci_staff, which reads the deletion
-- tables' status columns (0120) and nothing of orgs or billing, and writes
-- none of them. Both twins are therefore SECURITY DEFINER functions owned by
-- sbci_defs and executable by sbci_staff ALONE:
--
--   sbci_staff_resume_deletion(request, skip_wait, now)
--     THE resume transition, and the only one: `observer-cloud deletions
--     resume` (the operator, through the staff store login) and POST
--     /staff/api/deletions/{id}/resume both reach it through
--     store.ResumeDeletion, which writes the deletion.resumed staff_actions
--     row in the same transaction. A blocked org request takes back the
--     state of its step (announce and cooling_off: cooling_off; restore:
--     canceled; any other: purging) and restarts its step's clock; a
--     blocked account follow-up runs again, moved past await_deactivate
--     when skip_wait. Attempts and the error class are cleared and the
--     request is due at now. A request that is not blocked is untouched
--     (no row comes back). It returns the kind, the org (the follow-up's
--     personal org), the step and the state.
--   sbci_staff_org_deletion_preview(org)
--     What orgdeletion.DryRun reads: the org's kind, status, lifecycle
--     generation and host; WHETHER it has a subscription (never its Paddle
--     id) and that subscription's status (sbci_org_subscription's choice);
--     and the open request without its requesting account. Always one row
--     (found false for no such org).
--
-- Every function sets its search_path with a trailing pg_temp (0152), is
-- owned by sbci_defs and is executable by sbci_staff only
-- (db_definer_grants_test.go pins it).
--
-- Fork track: every statement is idempotent (CREATE OR REPLACE, GRANT,
-- REVOKE, ALTER ... OWNER).

SET LOCAL lock_timeout = '5s';

-- sbci_defs already holds SELECT, INSERT, UPDATE on org_deletion_requests
-- (0120) and SELECT on orgs (0047); it gains the follow-up columns the
-- resume reads and writes.
GRANT SELECT (request_id, personal_org_id, step, state) ON account_deletion_followups TO sbci_defs;
GRANT UPDATE (state, step, blocked_reason, attempts, last_error_class, next_attempt_at, updated_at)
    ON account_deletion_followups TO sbci_defs;

-- ---------------------------------------------------------------------------
-- sbci_staff_resume_deletion
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION sbci_staff_resume_deletion(p_request uuid, p_skip_wait boolean, p_now timestamptz)
RETURNS TABLE (
    o_kind   text,
    o_org_id uuid,
    o_step   text,
    o_state  text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_step  text;
    v_org   uuid;
    v_state text;
BEGIN
    IF p_request IS NULL OR p_now IS NULL THEN
        RETURN;
    END IF;
    SELECT r.step, r.org_id INTO v_step, v_org
      FROM public.org_deletion_requests r
     WHERE r.request_id = p_request AND r.state = 'blocked'
       FOR UPDATE;
    IF FOUND THEN
        v_state := CASE
            WHEN v_step IN ('announce', 'cooling_off') THEN 'cooling_off'
            WHEN v_step = 'restore' THEN 'canceled'
            ELSE 'purging'
        END;
        UPDATE public.org_deletion_requests r
           SET state = v_state, blocked_reason = NULL, attempts = 0, last_error_class = NULL,
               next_attempt_at = p_now, updated_at = p_now, step_entered_at = p_now
         WHERE r.request_id = p_request;
        o_kind := 'org';
        o_org_id := v_org;
        o_step := v_step;
        o_state := v_state;
        RETURN NEXT;
        RETURN;
    END IF;
    UPDATE public.account_deletion_followups f
       SET state = 'running', blocked_reason = NULL, attempts = 0, last_error_class = NULL,
           next_attempt_at = p_now, updated_at = p_now,
           step = CASE WHEN coalesce(p_skip_wait, false) AND f.step = 'await_deactivate' THEN 'delete_identity' ELSE f.step END
     WHERE f.request_id = p_request AND f.state = 'blocked'
     RETURNING 'account', f.personal_org_id, f.step, f.state
          INTO o_kind, o_org_id, o_step, o_state;
    IF FOUND THEN
        RETURN NEXT;
    END IF;
    RETURN;
END
$$;

ALTER FUNCTION sbci_staff_resume_deletion(uuid, boolean, timestamptz) OWNER TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_staff_resume_deletion(uuid, boolean, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_staff_resume_deletion(uuid, boolean, timestamptz) TO sbci_staff;

-- ---------------------------------------------------------------------------
-- sbci_staff_org_deletion_preview
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION sbci_staff_org_deletion_preview(p_org uuid)
RETURNS TABLE (
    found               boolean,
    kind                text,
    status              text,
    lifecycle_gen       bigint,
    host_id             text,
    has_subscription    boolean,
    subscription_status text,
    request_id          uuid,
    request_state       text,
    request_step        text,
    request_origin      text,
    purge_after         timestamptz,
    purge_gen           bigint,
    attempts            int,
    step_entered_at     timestamptz
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT o.org_id IS NOT NULL,
           coalesce(o.kind, ''), coalesce(o.status, ''), coalesce(o.lifecycle_gen, 0)::bigint, coalesce(o.host_id, ''),
           coalesce(s.paddle_subscription_id, '') <> '', coalesce(s.status, ''),
           r.request_id, r.state, r.step, r.origin, r.purge_after, coalesce(r.purge_gen, 0)::bigint,
           coalesce(r.attempts, 0), r.step_entered_at
      FROM (SELECT p_org AS org_id) q
      LEFT JOIN public.orgs o ON o.org_id = q.org_id
      LEFT JOIN LATERAL public.sbci_org_subscription(q.org_id) s ON o.org_id IS NOT NULL
      LEFT JOIN public.org_deletion_requests r ON r.org_id = q.org_id AND r.step <> 'done'
$$;

ALTER FUNCTION sbci_staff_org_deletion_preview(uuid) OWNER TO sbci_defs;
REVOKE ALL ON FUNCTION sbci_staff_org_deletion_preview(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbci_staff_org_deletion_preview(uuid) TO sbci_staff;

COMMENT ON FUNCTION sbci_staff_resume_deletion(uuid, boolean, timestamptz) IS
    'F004 (T18.3b): clears a blocked org deletion or account follow-up (store.ResumeDeletion writes the staff_actions row); sbci_staff only.';
COMMENT ON FUNCTION sbci_staff_org_deletion_preview(uuid) IS
    'F004 (T18.3b): the facts of one org''s deletion dry run (no Paddle id, no requesting account); sbci_staff only.';
