// Package cloudrelaysvc is the node side of the sealed cloud-session relay's
// pull lane (lane CCP-C; docs/cloud-sessions.md "Individual delivery through
// the sealed relay"): it pulls sealed frames, opens them with the node's
// relay key, checks the sender MAC, decodes and admits each batch exactly as
// the node's own cloud-session ingest route does (shiptoken.DecodeBody,
// shiptoken.Admit), lands it through the store seam (no second parser and no
// second ingest path), and acks what it landed or refused so the relay
// deletes it.
//
// I/O is injected: the network (the consent-gated gateway, through Remote),
// the landing (Land), the node's frame record (Ledger) and the outcome
// record. This package imports no network, SQL or process package
// (imports_test.go).
package cloudrelaysvc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/shiptoken"
)

// Frame is one pulled sealed frame.
type Frame struct {
	ID string
	// KeyID is the key id the relay filed the frame under.
	KeyID      string
	Ciphertext []byte
}

// Remote is the relay's node API (the gateway's gated relay family). Pull
// and Ack name the node's own key id, so the relay serves and deletes only
// that key's frames (lane CCP-INT finding D1); a relay whose active inbox is
// another key answers ErrRegisteredElsewhere.
type Remote interface {
	Pull(ctx context.Context, keyID string, max int) ([]Frame, error)
	Ack(ctx context.Context, keyID string, ids []string) (int64, error)
}

// ErrRegisteredElsewhere: the relay's active inbox is another key (another
// computer on the same account turned the relay on, or this computer's key
// was replaced). The node stops, acks nothing, and reports it.
var ErrRegisteredElsewhere = errors.New("cloudrelaysvc: the relay inbox is registered to another key (another computer, or a newer key)")

// ErrLandingCap is what Land returns when a batch would take the relay key
// past its own landing cap (cloudrelay.LandingRowsPerDay). The frame cannot
// land as it is, so it is dropped (acked) and counted, never left on the
// relay to block the inbox (finding D2).
var ErrLandingCap = errors.New("cloudrelaysvc: the relay landing cap is reached")

// Land lands one admitted envelope under tokenID and returns the rows it
// inserted.
type Land func(ctx context.Context, env orgcontract.PushEnvelope, tokenID string) (int, error)

// FrameRecord is the node's record of one authenticated frame id.
type FrameRecord struct {
	// Done: an earlier run already landed, dropped or refused this frame.
	// The same id again is a replay (review round 1, finding 6).
	Done bool
	// Attempts / FirstFailedAt: landings of this frame that failed so far
	// (review round 1, finding 5).
	Attempts      int
	FirstFailedAt time.Time
	// Floor is the record's trimmed edge: every frame sealed at or before it
	// counts as stale, because its id may have been dropped from the record
	// (cloudrelay.SeenFramesKept). Zero when nothing was ever dropped.
	Floor time.Time
}

// Ledger is the node's bounded record of the frames it handled (the store
// seam): the replay set and the failed-landing counts, keyed by the frame id
// the sender MAC authenticates (never the relay's own frame id).
type Ledger interface {
	// Seen returns the record of frameID under keyID (zero when unknown) and
	// the record's floor.
	Seen(ctx context.Context, keyID, frameID string) (FrameRecord, error)
	// Done records frameID as handled: landed, dropped or refused.
	Done(ctx context.Context, keyID, frameID string, sealedAt, now time.Time) error
	// Failed records one failed landing of frameID and returns the record
	// after it.
	Failed(ctx context.Context, keyID, frameID string, sealedAt, now time.Time) (FrameRecord, error)
}

// Event is one frame the run refused or dropped: what the node's audit record
// keeps (content-free: the frame id and a fixed reason).
type Event struct {
	FrameID string
	Reason  string
}

// Outcome is one Pull run's content-free result.
type Outcome struct {
	Frames   int64 // frames pulled
	Rows     int64 // rows landed
	Rejected int64 // frames refused (unreadable, sender MAC, not a batch; acked and deleted)
	// RejectedMAC counts the rejected frames whose sender MAC did not verify.
	RejectedMAC int64
	// Dropped counts frames that could never land (the landing cap): acked
	// and deleted.
	Dropped int64
	Kept    int64 // frames left on the relay for a later run
	Acked   int64 // frames the relay deleted
	// ErrorClass is a short fixed token ("" when every frame was handled).
	ErrorClass string
	// Events are the refused and dropped frames, for the audit record.
	Events []Event
}

// Error classes and event reasons.
const (
	ClassPull                = "pull_failed"
	ClassAck                 = "ack_failed"
	ClassLand                = "land_failed"
	ClassRegisteredElsewhere = "registered_elsewhere"
	ClassLedger              = "ledger_failed"
	ReasonUnreadable         = "unreadable"
	ReasonSenderMAC          = "sender_mac_invalid"
	ReasonNotABatch          = "not_a_batch"
	ReasonLandingCap         = "landing_cap"
	// ReasonReplayed: an authentic frame whose id this node already handled.
	ReasonReplayed = "replayed"
	// ReasonStale: an authentic frame sealed before cloudrelay.MaxFrameAge,
	// past cloudrelay.MaxFrameSkew ahead, or at or before the record's floor.
	ReasonStale = "stale"
	// ReasonLandFailed: a frame whose landing failed
	// cloudrelay.MaxLandAttempts times over cloudrelay.LandRetryWindow.
	ReasonLandFailed = "land_failed"
)

// frameFate is what happens to one frame.
type frameFate int

const (
	fateLanded  frameFate = iota // landed: ack
	fateReject                   // refused: ack (delete), count rejected, audit
	fateDrop                     // can never land: ack (delete), count dropped, audit
	fateKeep                     // a landing failure: no ack, the relay keeps it
	fateForeign                  // another key's frame: no ack, stop the run
)

// frameFacts is what the frame table judges.
type frameFacts struct {
	foreign                     bool
	openErr, decodeErr, landErr error
	// ledgerErr: the frame record could not be read or written, so a replay
	// cannot be ruled out; the frame stays on the relay.
	ledgerErr error
	// stale / replayed: the authenticated frame id and sealing time.
	stale, replayed bool
	// poison: the landing failed and the frame is past its retry bound.
	poison bool
}

// fateRule is one row of the frame table: the first whose match holds wins.
type fateRule struct {
	name   string
	match  func(frameFacts) bool
	fate   frameFate
	class  string
	reason string
}

var fateRules = []fateRule{
	{"another key's frame", func(f frameFacts) bool { return f.foreign }, fateForeign, ClassRegisteredElsewhere, ""},
	{"sender MAC", func(f frameFacts) bool { return errors.Is(f.openErr, cloudrelay.ErrSenderMAC) }, fateReject, "", ReasonSenderMAC},
	{"open failed", func(f frameFacts) bool { return f.openErr != nil }, fateReject, "", ReasonUnreadable},
	{"frame record unavailable", func(f frameFacts) bool { return f.ledgerErr != nil }, fateKeep, ClassLedger, ""},
	{"stale", func(f frameFacts) bool { return f.stale }, fateReject, "", ReasonStale},
	{"replayed", func(f frameFacts) bool { return f.replayed }, fateReject, "", ReasonReplayed},
	{"not a batch", func(f frameFacts) bool { return f.decodeErr != nil }, fateReject, "", ReasonNotABatch},
	{"landing cap", func(f frameFacts) bool { return errors.Is(f.landErr, ErrLandingCap) }, fateDrop, "", ReasonLandingCap},
	{"landing keeps failing", func(f frameFacts) bool { return f.landErr != nil && f.poison }, fateDrop, "", ReasonLandFailed},
	{"landing failed", func(f frameFacts) bool { return f.landErr != nil }, fateKeep, ClassLand, ""},
	{"landed", func(frameFacts) bool { return true }, fateLanded, "", ""},
}

func fateOf(f frameFacts) fateRule {
	for _, r := range fateRules {
		if r.match(f) {
			return r
		}
	}
	return fateRules[len(fateRules)-1]
}

// MaxRounds bounds one Pull run's pull rounds.
const MaxRounds = cloudrelay.MaxPullRounds

// foreignFrame reports a frame that is not this node's: the relay filed it
// under another key, or its header names another key. Such a frame is never
// opened and never acked (that would delete another computer's batch).
func foreignFrame(f Frame, keyID string) bool {
	if f.KeyID != "" && f.KeyID != keyID {
		return true
	}
	hdr, err := cloudrelay.FrameKeyID(f.Ciphertext)
	return err == nil && hdr != keyID
}

// staleFrame reports a sealing time outside the accepted window.
func staleFrame(sealedAt, floor, now time.Time) bool {
	return sealedAt.Before(now.Add(-cloudrelay.MaxFrameAge)) ||
		sealedAt.After(now.Add(cloudrelay.MaxFrameSkew)) ||
		(!floor.IsZero() && !sealedAt.After(floor))
}

// poisoned reports a failing frame past its retry bound.
func poisoned(rec FrameRecord, now time.Time) bool {
	return rec.Attempts >= cloudrelay.MaxLandAttempts && !rec.FirstFailedAt.IsZero() &&
		now.Sub(rec.FirstFailedAt) >= cloudrelay.LandRetryWindow
}

// Pull drains the relay inbox of this node's key: up to MaxRounds pulls of up
// to cloudrelay.MaxPullFrames frames each, stopping early when a round is
// empty, a landing fails, or the relay holds another key's frames. Frames it
// landed, refused or dropped are acked; frames whose landing failed stay on
// the relay (leased, then visible again) until a later run, their retry
// bound (then dropped) or the retention limit; another key's frames are
// never acked. Every authentic frame it lands, drops or refuses is recorded
// in ledger, so the same frame put again is refused as a replay. now nil
// means time.Now.
func Pull(ctx context.Context, key cloudrelay.KeyPair, mac cloudrelay.SenderMAC, remote Remote, land Land, ledger Ledger, now func() time.Time) (Outcome, error) {
	var out Outcome
	if !key.Valid() {
		return out, errors.New("cloudrelaysvc: no relay key")
	}
	if !mac.Valid() {
		return out, errors.New("cloudrelaysvc: no sender MAC secret")
	}
	if ledger == nil {
		return out, errors.New("cloudrelaysvc: no frame record")
	}
	if now == nil {
		now = time.Now
	}
	keyID := key.KeyID()
	tokenID := cloudrelay.LandingTokenID(keyID)
	for round := 0; round < MaxRounds; round++ {
		frames, err := remote.Pull(ctx, keyID, cloudrelay.MaxPullFrames)
		if errors.Is(err, ErrRegisteredElsewhere) {
			out.ErrorClass = ClassRegisteredElsewhere
			return out, err
		}
		if err != nil {
			out.ErrorClass = ClassPull
			return out, fmt.Errorf("cloudrelaysvc: pull: %w", err)
		}
		if len(frames) == 0 {
			return out, nil
		}
		var ack []string
		stop := false
		for _, f := range frames {
			out.Frames++
			if stop {
				out.Kept++
				continue
			}
			facts, opened, rows := judgeFrame(ctx, f, key, mac, keyID, tokenID, land, ledger, now())
			rule := fateOf(facts)
			// An authentic frame that leaves the relay is remembered, so the
			// same frame put again is refused as a replay. A stale or
			// replayed one is not re-recorded (its id is old or already in).
			if opened.FrameID != "" && rule.fate != fateKeep && rule.fate != fateForeign && !facts.stale && !facts.replayed {
				if err := ledger.Done(ctx, keyID, opened.FrameID, opened.SealedAt, now()); err != nil && out.ErrorClass == "" {
					out.ErrorClass = ClassLedger
				}
			}
			switch rule.fate {
			case fateLanded:
				out.Rows += int64(rows)
				ack = append(ack, f.ID)
			case fateReject:
				out.Rejected++
				if rule.reason == ReasonSenderMAC {
					out.RejectedMAC++
				}
				out.Events = append(out.Events, Event{FrameID: f.ID, Reason: rule.reason})
				ack = append(ack, f.ID)
			case fateDrop:
				out.Dropped++
				out.Events = append(out.Events, Event{FrameID: f.ID, Reason: rule.reason})
				ack = append(ack, f.ID)
			case fateKeep, fateForeign:
				out.Kept++
				out.ErrorClass = rule.class
				stop = true
			}
		}
		if len(ack) > 0 {
			n, err := remote.Ack(ctx, keyID, ack)
			out.Acked += n
			if errors.Is(err, ErrRegisteredElsewhere) {
				out.ErrorClass = ClassRegisteredElsewhere
				return out, err
			}
			if err != nil {
				if out.ErrorClass == "" {
					out.ErrorClass = ClassAck
				}
				return out, fmt.Errorf("cloudrelaysvc: ack: %w", err)
			}
		}
		if out.ErrorClass == ClassRegisteredElsewhere {
			return out, ErrRegisteredElsewhere
		}
		if stop {
			return out, nil
		}
	}
	return out, nil
}

// judgeFrame opens one frame and gathers the facts the frame table judges:
// the sender MAC, the replay record and age, the decode, and the landing.
// opened is the authenticated frame (zero when it did not open).
func judgeFrame(ctx context.Context, f Frame, key cloudrelay.KeyPair, mac cloudrelay.SenderMAC, keyID, tokenID string, land Land, ledger Ledger, now time.Time) (facts frameFacts, opened cloudrelay.Opened, rows int) {
	facts.foreign = foreignFrame(f, keyID)
	if facts.foreign {
		return facts, opened, 0
	}
	opened, facts.openErr = cloudrelay.Open(key, mac, f.Ciphertext)
	if facts.openErr != nil {
		return facts, cloudrelay.Opened{}, 0
	}
	rec, err := ledger.Seen(ctx, keyID, opened.FrameID)
	if err != nil {
		facts.ledgerErr = err
		return facts, opened, 0
	}
	facts.replayed = rec.Done
	facts.stale = staleFrame(opened.SealedAt, rec.Floor, now)
	if facts.replayed || facts.stale {
		return facts, opened, 0
	}
	env, err := shiptoken.DecodeBody(opened.Batch, encodingOf(opened.Batch), shiptoken.MaxBodyBytes)
	if err != nil {
		facts.decodeErr = err
		return facts, opened, 0
	}
	rows, facts.landErr = land(ctx, shiptoken.Admit(env, shiptoken.Binding{}).Envelope, tokenID)
	if facts.landErr != nil && !errors.Is(facts.landErr, ErrLandingCap) {
		after, ferr := ledger.Failed(ctx, keyID, opened.FrameID, opened.SealedAt, now)
		if ferr != nil {
			facts.ledgerErr = ferr
			return facts, opened, 0
		}
		facts.poison = poisoned(after, now)
	}
	return facts, opened, rows
}

// encodingOf names the plaintext's content encoding: the shipper gzips before
// it seals, and a body that is not gzip is read as identity.
func encodingOf(b []byte) string {
	if bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
		return "gzip"
	}
	return ""
}
