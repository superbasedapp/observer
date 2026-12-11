-- 263_telemetry_staged_dedup.sql — telemetry rail W2.1, cross-pass derive
-- dedup made durable. Migration 115's Derive deduplicated re-derives against
-- the payload's local "k" key, but stageEvent strips "k" from the wire
-- payload (it is not contract vocabulary), so the map never matched and
-- every pass re-staged every candidate — seqs grew without bound and, once
-- the ack watermark landed, acked-but-restaged rows re-sent forever.
--
-- The dedup key is LOCAL identity metadata (same content-free family as the
-- rest of the row: deterministic strings derived from local ids and day
-- buckets, never free text). It rides in its own column so the wire payload
-- stays exactly the contract Event.fields and Derive can cheaply load the
-- already-staged key set for its lookback window.
--
-- SIBLING LINEAGE (declared tolerance): this pair of files (148+149) was
-- upstreamed verbatim from the telemetry-rail branch, which had landed them as
-- ITS slots 115/116. A store migrated by that branch therefore already holds
-- telemetry_staged WITH dedup_key and idx_telemetry_staged_dedup while its
-- watermark (116) sits BELOW 148, so this ALTER re-raises "duplicate column
-- name" on a shape that is byte-identical to the one this file produces. The
-- Postgres lineage solves that class with ADD COLUMN IF NOT EXISTS; SQLite has
-- no such clause, and rebuilding the table would throw away the dedup keys of
-- rows still waiting for the batcher. The declared tolerance below is the
-- data-preserving form, and it is sound precisely because the skipped
-- statement's effect (the identical index) is already present from that
-- sibling file.
-- +observer:tolerate-error: duplicate column name: dedup_key
ALTER TABLE telemetry_staged ADD COLUMN dedup_key TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_telemetry_staged_dedup
    ON telemetry_staged(install_id, event, dedup_key);
