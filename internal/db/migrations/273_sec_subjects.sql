-- 273_sec_subjects.sql - the subjects of findings that are not about a
-- repository (security gap closure plan, lane T0): a container image, a
-- server, a cloud account or a domain. NODE-LOCAL, privacy sentinel, one
-- owner internal/store/secsubjects.go.
--
-- A subject's findings and scan runs already live in sec_findings and
-- sec_scan_runs under project_root_hash = sha256 of the subject's key
-- ("host:<id>"); no repository's commit check reads that hash. This table
-- gives the hash a name, so the pages show "web-1 (host)" instead of
-- "project not found".
--
--   root_hash      sha256 hex of the key, the findings' project_root_hash.
--   kind           'image', 'host', 'cloud' or 'domain' (internal/secsubject).
--   subject_id     the stable id the key was built from (an image digest,
--                  a hash of a host's machine id).
--   label          the name a person recognizes (an SSH alias, a host name,
--                  an image file name). Shown on the machine; it reaches the
--                  organization only under the full-content rule, and then
--                  through the security wire's reads, never by this name.
--   settings_json  how the subject was reached (the SSH alias, a folder),
--                  so a person can scan it again. Never on the wire.
--   proof_state    '' today; the attack surface lane records a domain's
--                  ownership proof here.
--   last_run_at    RFC3339 UTC of the newest recorded run.
CREATE TABLE IF NOT EXISTS sec_subjects (
    root_hash     TEXT PRIMARY KEY,
    kind          TEXT NOT NULL CHECK (kind IN ('image', 'host', 'cloud', 'domain')),
    subject_id    TEXT NOT NULL,
    label         TEXT NOT NULL DEFAULT '',
    settings_json TEXT NOT NULL DEFAULT '',
    proof_state   TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    last_run_at   TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_sec_subjects_kind ON sec_subjects(kind, last_run_at);
