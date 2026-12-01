-- 0162_assistant_host_reports.sql - each pooled host's setup assistant report
-- (staff model and harness control,
-- docs/plans/assistant-staff-model-harness-control-2026-11-30.md; ledger
-- PLATASSIST-8).
--
-- step: expand
--
-- WHY. Staff now choose the free setup assistant's provider, model and
-- harness in the availability envelope's assistant row. Whether a host can
-- serve a choice depends on that host: the provider keys placed there, the
-- harnesses its sidecar serves, its config. The worker asks every host for
-- its signed report (GET /platform/v1/assistant,
-- platformcontract.AssistantReport) once per reconciliation pass and keeps
-- the newest verified one here; the staff console reads it to offer only
-- choices every host can serve and to refuse the rest in plain words.
--
-- WHAT A ROW HOLDS. Ids and closed reason codes only (the host builds them;
-- platformcontract.AssistantReport.Validate is checked before a row is
-- written): never a key, a key file path, a host address or free text.
-- report_digest is the SHA-256 (hex) of the exact signed body.
--
-- GRANTS AND ROW-LEVEL SECURITY (as availability_deliveries, 0154): only the
-- roles below, each through a policy bound to that role. No customer data.
--
--   sbci_staff   SELECT.
--   sbci_worker  SELECT, INSERT, UPDATE.
--
-- sbci_api, sbci_app and sbci_aggregator hold nothing here.

SET LOCAL lock_timeout = '5s';

CREATE TABLE assistant_host_reports (
    host_id       text        NOT NULL PRIMARY KEY CHECK (host_id ~ '^[A-Za-z0-9._-]{1,64}$'),
    -- platformcontract.AssistantReport as the host signed it.
    report        jsonb       NOT NULL CHECK (jsonb_typeof(report) = 'object' AND pg_column_size(report) <= 65536),
    report_digest text        NOT NULL CHECK (report_digest ~ '^[0-9a-f]{64}$'),
    reported_at   timestamptz NOT NULL,
    -- The pairing check (open question Q3): the staged assistant input's
    -- provider and model, asked of this host's sidecar, which asks the
    -- provider's model listing (no tokens). NULL until a pair is staged and
    -- probed.
    probe_provider text        CHECK (probe_provider ~ '^[a-z0-9][a-z0-9_-]{0,31}$'),
    probe_model    text        CHECK (char_length(probe_model) BETWEEN 1 AND 128),
    probe_served   boolean,
    probe_reason   text        CHECK (probe_reason ~ '^[a-z_]{1,40}$'),
    probed_at      timestamptz,
    CONSTRAINT assistant_host_reports_probe_whole CHECK (
        (probe_provider IS NULL) = (probe_model IS NULL) AND
        (probe_provider IS NULL) = (probe_served IS NULL) AND
        (probe_provider IS NULL) = (probed_at IS NULL) AND
        (probe_served IS NOT TRUE OR probe_reason IS NULL))
);

COMMENT ON TABLE assistant_host_reports IS
    'Staff model and harness control: per pooled host, the newest verified setup assistant report (ids and closed reasons only; worker writes, staff reads).';

GRANT SELECT ON assistant_host_reports TO sbci_staff;
-- DELETE: the worker forgets the report of a host removed from its host
-- directory (store.ForgetAssistantHosts), the one way a stale host stops
-- holding a changed choice.
GRANT SELECT, INSERT, UPDATE, DELETE ON assistant_host_reports TO sbci_worker;

ALTER TABLE assistant_host_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE assistant_host_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY assistant_host_reports_staff_read ON assistant_host_reports
    FOR SELECT TO sbci_staff USING (true);
CREATE POLICY assistant_host_reports_worker ON assistant_host_reports
    FOR ALL TO sbci_worker USING (true) WITH CHECK (true);
