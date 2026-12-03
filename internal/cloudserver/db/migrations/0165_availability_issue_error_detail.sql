-- 0165_availability_issue_error_detail.sql - why an availability issue
-- request failed, in words the staff console shows (release v1.48.0 fix 1,
-- decision L-452; docs/saas-platform-control-plane-runbook.md section 5 and
-- section 10.4).
--
-- step: expand
--
-- WHY. A roll left the document signer on a 2026-11-16 build while the
-- worker composed availability bodies with sections that build does not
-- know. The signer refused every body, and all the console could say was
-- "Failed: signing failed (sign)": error_class (0154) is a fixed word, so
-- neither the refusal's reason nor the two builds reached anyone.
--
-- One nullable column on availability_issue_requests:
--
--   error_detail  more about a failed request, written by the worker with
--                 the outcome: the signer's refusal reason (built from the
--                 decode or Validate error's shape, never document content
--                 or key material: signerd.RefusalReason), the signer's and
--                 the worker's builds when they differ (error_class
--                 signer_out_of_date), or the last error of a request that
--                 failed pass after pass. NULL for every row before this
--                 step and for outcomes that need no detail. At most 500
--                 characters (the store cleans and bounds it first).
--
-- The worker sets it with the outcome (the grant below). Staff's UPDATE
-- grant (0154) names its columns, so a staff cancel cannot set it. Staff's
-- INSERT grant (0154) is table-wide and the staff append policy checks only
-- state = 'pending', so a staff session could name error_detail on a new
-- pending request; the staff insert path (store.RequestAvailabilityIssue)
-- never names it, and the worker overwrites it on the request's outcome.
-- Closing that needs a policy change (a step of its own, migcheck
-- policy-own-step) or a REVOKE (a contract step), so a later migration
-- closes it (docs/security.md CPSIGN-18). The row policies of 0154 are
-- unchanged and cover the new column.

SET LOCAL lock_timeout = '5s';

ALTER TABLE availability_issue_requests ADD COLUMN error_detail text;
-- NOT VALID (migcheck add-column-inline-constraint): the check binds every
-- write from here on; the rows before this step are all NULL, so nothing is
-- left for a later VALIDATE to prove.
ALTER TABLE availability_issue_requests
    ADD CONSTRAINT availability_issue_requests_error_detail_len
    CHECK (char_length(error_detail) BETWEEN 1 AND 500) NOT VALID;

COMMENT ON COLUMN availability_issue_requests.error_detail IS
    'v1.48.0 fix 1: why a request failed (signer refusal reason, both builds of an out-of-date signer); never document content.';

GRANT UPDATE (error_detail) ON availability_issue_requests TO sbci_worker;
