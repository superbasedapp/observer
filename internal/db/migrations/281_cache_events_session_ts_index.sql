-- 281_cache_events_session_ts_index.sql: a (session_id, timestamp, id) index
-- on cache_events for the org push's per-session event window (lane
-- node-cpu-2).
--
-- WHY. store.SelectSessionCacheEvents (sessionCacheEventsQuery) reads every
-- event of the trailing window, newest first per session:
--
--   ROW_NUMBER() OVER (PARTITION BY session_id ORDER BY timestamp DESC, id DESC)
--   ... FROM cache_events WHERE timestamp >= ?
--
-- No index held timestamp, so SQLite walked idx_cache_events_session and read
-- every row of all time from the table to test its timestamp: 10.4 s a read
-- on a node with 3.2 million events (140,000 in the window), on every push
-- tick that recomputed the family. With this index the timestamp test happens
-- in the index and only the window's rows are read from the table, already
-- in the window's order: 0.7 to 1.2 s there, with or without ANALYZE
-- statistics (a node has none, so the plan must not depend on a skip-scan).
-- internal/store/cacheeventorgrows_test.go pins the plan.
--
-- Index-only: no column, no table, no wire shape change. cache_events is
-- NODE-LOCAL; no paired server migration, no privacy-sentinel change (no new
-- table name). idx_cache_events_session stays: dropping an index a released
-- step created is not this lane's call.

CREATE INDEX IF NOT EXISTS idx_cache_events_session_ts
    ON cache_events(session_id, timestamp DESC, id DESC);
