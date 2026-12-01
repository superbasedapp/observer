package cloudrelaysvc_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/cloudrelaysvc"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// storeLedger is the production frame record (cmd/observer wires the same):
// the store's cloud_relay_frames.
type storeLedger struct{ s *store.Store }

func (l storeLedger) Seen(ctx context.Context, keyID, frameID string) (cloudrelaysvc.FrameRecord, error) {
	r, err := l.s.CloudRelayFrameSeen(ctx, keyID, frameID)
	return cloudrelaysvc.FrameRecord{Done: r.Done, Attempts: r.Attempts, FirstFailedAt: r.FirstFailedAt, Floor: r.Floor}, err
}

func (l storeLedger) Done(ctx context.Context, keyID, frameID string, sealedAt, now time.Time) error {
	return l.s.CloudRelayFrameDone(ctx, keyID, frameID, sealedAt, now)
}

func (l storeLedger) Failed(ctx context.Context, keyID, frameID string, sealedAt, now time.Time) (cloudrelaysvc.FrameRecord, error) {
	r, err := l.s.CloudRelayFrameFailed(ctx, keyID, frameID, sealedAt, now)
	return cloudrelaysvc.FrameRecord{Done: r.Done, Attempts: r.Attempts, FirstFailedAt: r.FirstFailedAt, Floor: r.Floor}, err
}

// memLedger is an in-memory frame record for tests that land nowhere.
type memLedger struct {
	recs  map[string]cloudrelaysvc.FrameRecord
	floor time.Time
}

func newMemLedger() *memLedger { return &memLedger{recs: map[string]cloudrelaysvc.FrameRecord{}} }

func (m *memLedger) Seen(_ context.Context, keyID, frameID string) (cloudrelaysvc.FrameRecord, error) {
	r := m.recs[keyID+"/"+frameID]
	r.Floor = m.floor
	return r, nil
}

func (m *memLedger) Done(_ context.Context, keyID, frameID string, _, _ time.Time) error {
	r := m.recs[keyID+"/"+frameID]
	r.Done = true
	m.recs[keyID+"/"+frameID] = r
	return nil
}

func (m *memLedger) Failed(_ context.Context, keyID, frameID string, _, now time.Time) (cloudrelaysvc.FrameRecord, error) {
	r := m.recs[keyID+"/"+frameID]
	r.Attempts++
	if r.FirstFailedAt.IsZero() {
		r.FirstFailedAt = now
	}
	m.recs[keyID+"/"+frameID] = r
	return r, nil
}

// TestPullRefusesAReplayedFrame (review round 1, finding 6): the relay, or
// anyone holding a put token, putting a frame the node already handled
// again gets it refused as replayed (acked, audited), never landed twice;
// the record lives in the node's store, so it survives the pull process.
func TestPullRefusesAReplayedFrame(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	k, _ := cloudrelay.GenerateKey(nil)
	frame := sealedBatch(t, k.PublicKey(), cloudEnv("cc-replay"))
	remote := &fakeRemote{queue: [][]cloudrelaysvc.Frame{{{ID: "f1", Ciphertext: frame}}}}
	out, err := cloudrelaysvc.Pull(ctx, k, testMAC, remote, storeLand(s), storeLedger{s}, nil)
	if err != nil || out.Rows != 2 || out.Rejected != 0 {
		t.Fatalf("first delivery: %+v %v", out, err)
	}
	remote.queue = [][]cloudrelaysvc.Frame{{{ID: "f2", Ciphertext: frame}}}
	out, err = cloudrelaysvc.Pull(ctx, k, testMAC, remote, storeLand(s), storeLedger{s}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Rejected != 1 || out.Rows != 0 || len(out.Events) != 1 || out.Events[0].Reason != cloudrelaysvc.ReasonReplayed {
		t.Fatalf("replay: %+v", out)
	}
	if len(remote.acked) != 2 {
		t.Fatalf("acked %v, want the replay acked as rejected too", remote.acked)
	}
}

// TestPullRefusesStaleFrames (finding 6): a frame sealed before
// cloudrelay.MaxFrameAge, too far ahead, or at or below the record's floor
// is refused as stale.
func TestPullRefusesStaleFrames(t *testing.T) {
	ctx := context.Background()
	k, _ := cloudrelay.GenerateKey(nil)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	seal := func(at time.Time) []byte {
		t.Helper()
		f, err := cloudrelay.SealAt(nil, at, k.PublicKey(), testMAC, gzipJSON(t, cloudEnv("cc-stale")))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	landed := 0
	land := func(context.Context, orgcontract.PushEnvelope, string) (int, error) { landed++; return 1, nil }
	for _, c := range []struct {
		name  string
		at    time.Time
		floor time.Time
		stale bool
	}{
		{"fresh", now.Add(-time.Hour), time.Time{}, false},
		{"older than the relay keeps frames", now.Add(-cloudrelay.MaxFrameAge - time.Minute), time.Time{}, true},
		{"too far ahead", now.Add(cloudrelay.MaxFrameSkew + time.Minute), time.Time{}, true},
		{"at the record's floor", now.Add(-time.Hour), now.Add(-time.Hour), true},
		{"after the record's floor", now.Add(-time.Hour), now.Add(-2 * time.Hour), false},
	} {
		led := newMemLedger()
		led.floor = c.floor
		landed = 0
		remote := &fakeRemote{queue: [][]cloudrelaysvc.Frame{{{ID: "f", Ciphertext: seal(c.at)}}}}
		out, err := cloudrelaysvc.Pull(ctx, k, testMAC, remote, land, led, func() time.Time { return now })
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		gotStale := out.Rejected == 1 && len(out.Events) == 1 && out.Events[0].Reason == cloudrelaysvc.ReasonStale
		if gotStale != c.stale || (c.stale && landed != 0) || (!c.stale && landed != 1) {
			t.Errorf("%s: outcome %+v landed %d, want stale=%v", c.name, out, landed, c.stale)
		}
	}
}

// TestPullDropsAFrameThatKeepsFailingToLand (review round 1, finding 5): a
// frame whose landing fails is kept for a later run, but once it has failed
// cloudrelay.MaxLandAttempts times over at least cloudrelay.LandRetryWindow
// it is dropped (acked, audited as land_failed), so it cannot hold the inbox
// for good; a short outage (many failures inside the window) drops nothing.
func TestPullDropsAFrameThatKeepsFailingToLand(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	k, _ := cloudrelay.GenerateKey(nil)
	frame := sealedBatch(t, k.PublicKey(), cloudEnv("cc-poison"))
	failing := func(context.Context, orgcontract.PushEnvelope, string) (int, error) {
		return 0, errors.New("constraint violation")
	}
	t0 := time.Now().UTC()
	clock := t0
	remote := &fakeRemote{}
	run := func() cloudrelaysvc.Outcome {
		remote.queue = [][]cloudrelaysvc.Frame{{{ID: "poison", Ciphertext: frame}}}
		out, err := cloudrelaysvc.Pull(ctx, k, testMAC, remote, failing, storeLedger{s}, func() time.Time { return clock })
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// Twenty failures inside half an hour: a short outage, still kept.
	for i := 0; i < 20; i++ {
		clock = t0.Add(time.Duration(i) * 90 * time.Second)
		if out := run(); out.Kept != 1 || out.ErrorClass != cloudrelaysvc.ClassLand {
			t.Fatalf("run %d: %+v", i, out)
		}
	}
	if len(remote.acked) != 0 {
		t.Fatalf("dropped inside the retry window: acked %v", remote.acked)
	}
	clock = t0.Add(cloudrelay.LandRetryWindow + time.Minute)
	out := run()
	if out.Dropped != 1 || len(out.Events) != 1 || out.Events[0].Reason != cloudrelaysvc.ReasonLandFailed || len(remote.acked) != 1 {
		t.Fatalf("past its bound: %+v acked %v", out, remote.acked)
	}
	// Audited in the node's record, and remembered: the same frame again is
	// a replay.
	if out := run(); out.Rejected != 1 || out.Events[0].Reason != cloudrelaysvc.ReasonReplayed {
		t.Fatalf("after the drop: %+v", out)
	}
}

// TestFrameRecordPrunesByAge: a handled frame older than
// cloudrelay.MaxFrameAge leaves the record (it is refused as stale anyway).
func TestFrameRecordPrunesByAge(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Now().UTC()
	if err := s.CloudRelayFrameDone(ctx, "k", "old", now.Add(-cloudrelay.MaxFrameAge-time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.CloudRelayFrameDone(ctx, "k", "new", now, now); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.CloudRelayFrameSeen(ctx, "k", "old"); r.Done {
		t.Error("an expired frame id was kept")
	}
	if r, _ := s.CloudRelayFrameSeen(ctx, "k", "new"); !r.Done {
		t.Error("a handled frame id was not recorded")
	}
}

// gzipJSON is an envelope the way the shipper gzips it before sealing.
func gzipJSON(t *testing.T, env orgcontract.PushEnvelope) []byte {
	t.Helper()
	raw, _ := json.Marshal(env)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	return gz.Bytes()
}
