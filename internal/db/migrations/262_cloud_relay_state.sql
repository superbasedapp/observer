-- 262: cloud_relay_state and cloud_relay_events - the node's own record of
-- the sealed cloud-session relay (lane CCP-C, hardened by lane CCP-INT;
-- docs/cloud-sessions.md "Individual delivery through the sealed relay";
-- ledger CCPLUG-3).
--
-- cloud_relay_state: one row (id = 1), written only through
-- internal/store/cloudrelay.go:
--
--   consent_version / consent_accepted_at / consent_revoked_at
--       the relay consent the owner accepted on the dashboard (or with
--       `observer cloud relay enable --consent <version>`); the pull lane is
--       off unless it is the current text and not revoked
--       (cloudrelay.PullAllowed). Absent row = never opted in = off.
--   key_id / public_key / registered_at
--       the node's relay public key and when the relay accepted it. The
--       PRIVATE key and the sender MAC secret are not here: they live in the
--       node keystore (service sbo-cloud-relay-v1: OS keychain first, a
--       hardened 0600 file fallback), never in the database.
--   pending_revoke_at
--       set when `relay disable` turned the relay off on this computer but
--       the relay could not be reached to revoke the inbox; the daemon (and
--       the next relay command) retries until the relay answers, then clears
--       it.
--   registered_elsewhere_at
--       set when the relay answered that its active inbox is another key
--       (another computer on the account turned the relay on): the pull
--       lane stops and status says so; cleared by a new registration.
--   landed_day / landed_day_rows
--       the relay's own landing cap (cloudrelay.LandingRowsPerDay): rows the
--       relay key landed on that UTC day.
--   last_pull_at / last_pull_frames / last_landed_rows / last_rejected_frames
--   / last_dropped_frames / last_error, total_frames / total_rows /
--   total_rejected / total_rejected_mac / total_dropped
--       content-free counters of the pull lane, and a short error class.
--
--   seen_floor
--       the trimmed edge of cloud_relay_frames (review round 1, finding 6):
--       every frame sealed at or before it is refused as stale, because its
--       id may have been dropped from the record.
--
-- cloud_relay_events: the audit record of every frame the node refused
-- (unreadable, sender MAC invalid, not a batch, replayed, stale) or dropped
-- (landing cap, a landing that kept failing), with the frame id and a fixed
-- reason only; trimmed to the newest 1000.
--
-- cloud_relay_frames (review round 1, findings 5 and 6): the node's bounded
-- record of the frames it handled, keyed by the frame id the sender MAC
-- authenticates (never the relay's own id). state 'done' is the replay set
-- (landed, dropped or refused: the same frame again is refused as
-- replayed); state 'failing' counts a frame's failed landings (attempts,
-- first_failed_at) until it lands or is dropped past its retry bound
-- (cloudrelay.MaxLandAttempts over cloudrelay.LandRetryWindow). sealed_at is
-- the frame's own sealing time, fixed-width UTC seconds so it sorts as
-- text. Pruned past cloudrelay.MaxFrameAge and trimmed to the newest
-- cloudrelay.SeenFramesKept, raising seen_floor.
--
-- NODE-LOCAL, the posture of every cloud_* table: never on the org-push wire,
-- no org share key, no paired orgserver migration; both names join the
-- forbidden-table sentinel in tests/invariant/privacy_test.go.
CREATE TABLE cloud_relay_state (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    consent_version         TEXT    NOT NULL DEFAULT '',
    consent_accepted_at     TEXT    NOT NULL DEFAULT '',
    consent_revoked_at      TEXT    NOT NULL DEFAULT '',
    key_id                  TEXT    NOT NULL DEFAULT '',
    public_key              TEXT    NOT NULL DEFAULT '',
    registered_at           TEXT    NOT NULL DEFAULT '',
    pending_revoke_at       TEXT    NOT NULL DEFAULT '',
    registered_elsewhere_at TEXT    NOT NULL DEFAULT '',
    landed_day              TEXT    NOT NULL DEFAULT '',
    landed_day_rows         INTEGER NOT NULL DEFAULT 0,
    last_pull_at            TEXT    NOT NULL DEFAULT '',
    last_pull_frames        INTEGER NOT NULL DEFAULT 0,
    last_landed_rows        INTEGER NOT NULL DEFAULT 0,
    last_rejected_frames    INTEGER NOT NULL DEFAULT 0,
    last_dropped_frames     INTEGER NOT NULL DEFAULT 0,
    last_error              TEXT    NOT NULL DEFAULT '',
    total_frames            INTEGER NOT NULL DEFAULT 0,
    total_rows              INTEGER NOT NULL DEFAULT 0,
    total_rejected          INTEGER NOT NULL DEFAULT 0,
    total_rejected_mac      INTEGER NOT NULL DEFAULT 0,
    total_dropped           INTEGER NOT NULL DEFAULT 0,
    seen_floor              TEXT    NOT NULL DEFAULT '',
    updated_at              TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE cloud_relay_events (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    at       TEXT    NOT NULL,
    key_id   TEXT    NOT NULL DEFAULT '',
    frame_id TEXT    NOT NULL DEFAULT '',
    reason   TEXT    NOT NULL
);

CREATE TABLE cloud_relay_frames (
    key_id          TEXT    NOT NULL,
    frame_id        TEXT    NOT NULL,
    sealed_at       TEXT    NOT NULL,
    state           TEXT    NOT NULL CHECK (state IN ('done', 'failing')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    first_failed_at TEXT    NOT NULL DEFAULT '',
    updated_at      TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (key_id, frame_id)
);

CREATE INDEX idx_cloud_relay_frames_sealed ON cloud_relay_frames (sealed_at);
