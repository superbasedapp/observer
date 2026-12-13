-- 271: the telemetry collector's durable dedup record (TEL-S10,
-- docs/plans/v1492/README.md reserves this number for lane TELEM).
--
-- Until this step a derive pass deduplicated against the telemetry_staged
-- rows created in its own 2h lookback. A staged row older than 2h no longer
-- counted, so day_active was staged again about every 2h15m, a session longer
-- than 2h got a second session_start when it ended, and the counters lost the
-- rows between one staging and the next window. The 2h lookback also never
-- reached activity from before a daemon gap or a sleep longer than 2h.
--
--   telemetry_stage_keys    one row per (event, dedup_key) identity a pass
--                           has staged, kept after the staged row is sent,
--                           acked, evicted or aged out, so the identity is
--                           never staged twice. staged_at is the pass time;
--                           rows older than the retention horizon
--                           (internal/telemetry stageKeyRetention, 96h, a
--                           day longer than the 72h derive lookback) are
--                           pruned by the derive pass.
--   telemetry_derive_state  singleton (CHECK id = 1), written by the first
--                           derive pass after this step:
--                           counters_from is the created_at of the newest
--                           staged row of a counter event when the store had
--                           staged before (an upgrade: the earlier build
--                           already counted the activity up to it under a
--                           different key), '' on a fresh store (and when
--                           no counter row was staged). Written once.
--                           turn_key is this install's random key for the
--                           prompt_cycle turn_id (a keyed hash of the local
--                           prompt action id, so the wire never carries the
--                           local id): minted by the first pass that stages
--                           a cycle, cleared when the install id is reset
--                           (`observer telemetry reset-id`), so the turn
--                           ids of the old and the new install id cannot be
--                           joined (v1.49.2 review S5).
--
-- Written only by internal/store/telemetry.go (the telemetry store seam). It
-- creates no reference to telemetry_staged / telemetry_state: those come from
-- the fork track (internal/db/forkmigrations F001/F002), which runs after this
-- lineage's steps, so on a fresh store they do not exist yet here.
--
-- NODE-LOCAL: both tables hold local identity keys only (session ids, day and
-- hour buckets, prompt action ids) and the local turn key, never content, and
-- never cross the push wire (the privacy sentinel lists them). The turn key
-- never leaves the machine.

CREATE TABLE IF NOT EXISTS telemetry_stage_keys (
    event      TEXT NOT NULL,
    dedup_key  TEXT NOT NULL,
    staged_at  TEXT NOT NULL,
    PRIMARY KEY (event, dedup_key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_telemetry_stage_keys_staged ON telemetry_stage_keys(staged_at);

CREATE TABLE IF NOT EXISTS telemetry_derive_state (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    counters_from  TEXT NOT NULL DEFAULT '',
    turn_key       TEXT NOT NULL DEFAULT ''
);
