-- 275_sec_finding_context_key.sql - the second identity of a finding
-- (security gap closure plan, lane A6).
--
-- sec_findings.context_key is a digest of the code around the flagged lines
-- (secfinding.ContextKey): the flagged lines and two lines either side,
-- whitespace-normalized, blank lines dropped. It is a FALLBACK the SARIF import
-- matches a finding by when no row holds the finding's local key, so a flaw
-- that came back at another line (code inserted above it) reopens the row it
-- was closed on instead of opening a second one. It is never a lifecycle key:
-- no existing row is re-keyed, and a row that has no context key (every row
-- written before this step) is matched by its local key alone until a later
-- import sights it again.
--
-- '' means the finding has no second identity (the file could not be read, or
-- the flagged lines are too short or too common to say where it is).
--
-- NODE-LOCAL: sec_findings is in the privacy sentinel's forbidden-table list
-- and the org row builder selects its columns by name, never this one. NO
-- server pair. One writer: internal/store/secfindings.go (UpsertSecFinding and
-- ReuseSecFindingKeys). Never content: a hash.

ALTER TABLE sec_findings ADD COLUMN context_key TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_sec_findings_context
    ON sec_findings (project_root_hash, rule_id, context_key)
    WHERE context_key <> '';
