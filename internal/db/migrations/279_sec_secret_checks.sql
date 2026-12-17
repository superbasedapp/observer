-- 279_sec_secret_checks.sql - the last answer of "does this leaked secret
-- still work" for a secret finding (security gap closure plan, lane S9;
-- component security.secret-check). NODE-LOCAL, privacy sentinel, one owner
-- internal/store/secsecretchecks.go.
--
-- Never the value: a check reads it again from the file, sends it once to
-- the key's own issuer and forgets it. Only a check that sent a request is
-- recorded, so "still works" stays until a later answer says otherwise.
--
--   finding_id         sec_findings.id of the secret finding.
--   project_root_hash  the finding's project, for scoped reads and removal.
--   issuer             the issuer row asked: 'github', 'aws', 'slack' or 'stripe'.
--   verdict            'works', 'refused' or 'unknown' (could not tell).
--   reason             why (internal/secliveness Reason).
--   checked_at         RFC3339 UTC of the answer.
--   surface            where a person started it: 'cli' or 'dashboard'.
CREATE TABLE IF NOT EXISTS sec_secret_checks (
    finding_id        TEXT PRIMARY KEY,
    project_root_hash TEXT NOT NULL,
    issuer            TEXT NOT NULL,
    verdict           TEXT NOT NULL CHECK (verdict IN ('works', 'refused', 'unknown')),
    reason            TEXT NOT NULL DEFAULT '',
    checked_at        TEXT NOT NULL,
    surface           TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_sec_secret_checks_verdict ON sec_secret_checks(verdict);
