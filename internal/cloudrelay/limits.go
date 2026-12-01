package cloudrelay

import "time"

// The relay's limits, one table of constants every side reads. The relay
// enforces them; the shipper and the node use them to stay inside.
const (
	// MaxFrameBytes caps one sealed frame. The flush's largest envelope is
	// 8 MiB uncompressed (internal/cloudsessionnet.MaxEnvelopeBytes) and the
	// shipper compresses before it seals, so 8 MiB of ciphertext leaves room.
	MaxFrameBytes = 8 << 20
	// MaxPendingFrames caps the frames waiting in one inbox. A full inbox
	// refuses new frames (429 relay_inbox_full) until the node pulls.
	MaxPendingFrames = 2000
	// MaxPendingBytes caps the ciphertext waiting in one inbox.
	MaxPendingBytes = 256 << 20
	// Retention is how long a frame waits for the node before the relay
	// deletes it unread (plan section 9, CCPLUG-3). A pulled frame is deleted
	// when the node acks it, which is normally seconds after the pull.
	Retention = 7 * 24 * time.Hour
	// LeaseDuration is how long a pulled, unacked frame stays hidden from the
	// next pull, so a node that crashed between pull and ack gets it again
	// instead of losing it.
	LeaseDuration = 5 * time.Minute
	// MaxPullFrames caps the frames one pull returns.
	MaxPullFrames = 20
	// MaxPullBytes caps the ciphertext one pull returns (at least one frame is
	// always returned when one is waiting, whatever its size).
	MaxPullBytes = 24 << 20
	// MaxAckIDs caps the ids one ack names.
	MaxAckIDs = 100
	// PutsPerMinute is the per-inbox put rate. A flush runs at most a few
	// times a minute (the flush trigger table: start, prompt, periodic,
	// final), so this leaves room for several parallel sessions. It must stay
	// below the node's drain rate (DrainPerMinute), or a busy account fills
	// its inbox faster than its node empties it (lane CCP-INT finding D2;
	// TestDrainExceedsPutRate).
	PutsPerMinute = 60
	// PullInterval is the node's default pull cadence while the relay is on.
	PullInterval = 2 * time.Minute
	// MaxPullRounds bounds one node pull run's pull rounds (each up to
	// MaxPullFrames frames).
	MaxPullRounds = 20
	// LandingRowsPerDay is the relay's own landing cap on the node: the rows
	// (actions plus token rows) one relay key may land per UTC day. It
	// replaces the ship-token lifetime volume cap for relay batches (a relay
	// key lives as long as the owner keeps it, so a lifetime cap would jam the
	// inbox for good). A frame that would cross it, or whose batch alone is
	// larger, is dropped and counted (reason landing_cap), never left on the
	// relay to block the inbox.
	LandingRowsPerDay = 200_000
	// MaxFrameAge is how long after its sealing time a frame is still
	// accepted (review round 1, finding 6): the relay's retention plus a day
	// of slack for a VM clock behind the node's. An older frame is refused
	// as stale (a frame the relay kept past retention, or a replay of one
	// the node's record no longer holds).
	MaxFrameAge = Retention + 24*time.Hour
	// MaxFrameSkew is how far in the future a frame's sealing time may be
	// (a VM clock ahead of the node's); further ahead is refused as stale.
	MaxFrameSkew = time.Hour
	// SeenFramesKept bounds the node's record of the frames it handled
	// (the replay set). Past it the oldest are dropped and the record's
	// floor moves up to their sealing time: every frame sealed at or before
	// the floor is refused as stale, so a dropped id can never be replayed.
	// At PutsPerMinute a full week of puts is about 600,000 frames; a key
	// that lands that many keeps the newest 100,000 (about 28 hours at the
	// full put rate).
	SeenFramesKept = 100_000
	// MaxLandAttempts and LandRetryWindow bound a frame whose landing keeps
	// failing (review round 1, finding 5): once it has failed this many times
	// AND its first failure is at least the window old, it is dropped (acked,
	// audited as land_failed), so one bad frame cannot hold the inbox. Both
	// must hold, so a short node-side outage (a locked database for a few
	// pull runs) drops nothing.
	MaxLandAttempts = 8
	LandRetryWindow = time.Hour
)

// DrainPerMinute is the most frames one node drains per minute at the
// default cadence.
func DrainPerMinute() float64 {
	return float64(MaxPullRounds*MaxPullFrames) / PullInterval.Minutes()
}
