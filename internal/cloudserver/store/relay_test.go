package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// relay_test.go covers the relay store seam's caps, lease and deletion-pass
// purge (cloud migration 0163, lane CCP-C). The HTTP surface is covered in
// internal/cloudserver/api/relay_test.go.

func registerTestInbox(t *testing.T, s *store.Store, acct string, now time.Time) (store.RelayInbox, cloudrelay.KeyPair) {
	t.Helper()
	k, _ := cloudrelay.GenerateKey(nil)
	raw, id, _ := cloudrelay.ParsePublicKey(k.PublicKey())
	tok, _ := cloudrelay.NewToken(nil)
	in, _, err := s.RegisterRelayInbox(context.Background(), store.RelayInboxRegistration{
		AccountID: acct, DeviceID: uuid.NewString(), KeyID: id, PublicKey: raw,
		TokenHash: cloudrelay.HashToken(tok), ConsentVersion: cloudrelay.ConsentVersion,
		TokenExpiresAt: now.Add(cloudrelay.TokenLifetime),
	}, now)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	return in, k
}

func TestRelayInboxCaps(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	now := time.Now()
	acct := makeAccount(t, s)
	in, k := registerTestInbox(t, s, acct, now)
	frame, _ := cloudrelay.Seal(nil, k.PublicKey(), relayTestMAC, []byte("batch"))

	lim := store.RelayPutLimits{MaxPendingFrames: 2, MaxPendingBytes: 1 << 20, Retention: cloudrelay.Retention}
	for i := 0; i < 2; i++ {
		if _, _, err := s.PutRelayFrame(ctx, acct, in.InboxID, in.KeyID, frame, lim, now); err != nil {
			t.Fatalf("put %d: %v", i, err)
		}
	}
	if _, _, err := s.PutRelayFrame(ctx, acct, in.InboxID, in.KeyID, frame, lim, now); !errors.Is(err, store.ErrRelayInboxFull) {
		t.Fatalf("frame cap: %v", err)
	}
	byteLim := store.RelayPutLimits{MaxPendingFrames: 100, MaxPendingBytes: int64(3*len(frame) - 1), Retention: cloudrelay.Retention}
	if _, _, err := s.PutRelayFrame(ctx, acct, in.InboxID, in.KeyID, frame, byteLim, now); !errors.Is(err, store.ErrRelayInboxFull) {
		t.Fatalf("byte cap: %v", err)
	}
	// A key id other than the inbox's is refused as no inbox.
	if _, _, err := s.PutRelayFrame(ctx, acct, in.InboxID, "0000000000000000", frame, lim, now); !errors.Is(err, store.ErrRelayNoInbox) {
		t.Fatalf("other key: %v", err)
	}

	// Pull respects the byte budget (always one) and the lease.
	got, err := s.PullRelayFrames(ctx, acct, in.KeyID, 20, 1, cloudrelay.LeaseDuration, now)
	if err != nil || len(got) != 1 {
		t.Fatalf("pull with a 1-byte budget = %d, %v", len(got), err)
	}
	got2, _ := s.PullRelayFrames(ctx, acct, in.KeyID, 20, 1<<20, cloudrelay.LeaseDuration, now)
	if len(got2) != 1 || got2[0].FrameID == got[0].FrameID {
		t.Fatalf("second pull = %+v", got2)
	}
	// After the lease lapses an unacked frame comes back.
	got3, _ := s.PullRelayFrames(ctx, acct, in.KeyID, 20, 1<<20, cloudrelay.LeaseDuration, now.Add(cloudrelay.LeaseDuration+time.Second))
	if len(got3) != 2 {
		t.Fatalf("after the lease: %d frames", len(got3))
	}
	// Expired frames are never pulled.
	if late, _ := s.PullRelayFrames(ctx, acct, in.KeyID, 20, 1<<20, cloudrelay.LeaseDuration, now.Add(cloudrelay.Retention+time.Hour)); len(late) != 0 {
		t.Fatalf("expired frames pulled: %d", len(late))
	}
	if _, err := s.AckRelayFrames(ctx, acct, in.KeyID, []string{"not-a-uuid"}); !errors.Is(err, store.ErrRelayBadFrameID) {
		t.Fatalf("bad id: %v", err)
	}
}

func TestRelayResolveToken(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	if _, err := s.ResolveRelayToken(ctx, cloudrelay.HashToken("sborl_nope")); !errors.Is(err, store.ErrRelayTokenUnknown) {
		t.Fatalf("unknown: %v", err)
	}
	now := time.Now()
	acct := makeAccount(t, s)
	k, _ := cloudrelay.GenerateKey(nil)
	raw, id, _ := cloudrelay.ParsePublicKey(k.PublicKey())
	tok, _ := cloudrelay.NewToken(nil)
	if _, _, err := s.RegisterRelayInbox(ctx, store.RelayInboxRegistration{
		AccountID: acct, DeviceID: uuid.NewString(), KeyID: id, PublicKey: raw,
		TokenHash: cloudrelay.HashToken(tok), ConsentVersion: cloudrelay.ConsentVersion,
		TokenExpiresAt: now.Add(time.Hour),
	}, now); err != nil {
		t.Fatal(err)
	}
	got, err := s.ResolveRelayToken(ctx, cloudrelay.HashToken(tok))
	if err != nil || got.AccountID != acct || got.KeyID != id || got.Revoked || got.AccountStatus != "active" {
		t.Fatalf("resolve = %+v, %v", got, err)
	}
	if _, _, err := s.RevokeRelayInbox(ctx, acct, now); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ResolveRelayToken(ctx, cloudrelay.HashToken(tok)); !got.Revoked {
		t.Fatal("a revoked inbox resolves as live")
	}
	if _, err := s.RelayInboxStatus(ctx, acct); !errors.Is(err, store.ErrRelayNoInbox) {
		t.Fatalf("status after revoke: %v", err)
	}
	// Lane CCP-INT finding D7: the revoked inbox record is swept once its
	// token has expired; before that it still answers "revoked".
	if n, err := s.SweepExpiredRelayFrames(ctx, now.Add(30*time.Minute)); err != nil || n != 0 {
		t.Fatalf("early sweep = %d, %v", n, err)
	}
	if n, err := s.SweepExpiredRelayFrames(ctx, now.Add(2*time.Hour)); err != nil || n != 1 {
		t.Fatalf("sweep of the revoked inbox = %d, %v", n, err)
	}
	if _, err := s.ResolveRelayToken(ctx, cloudrelay.HashToken(tok)); !errors.Is(err, store.ErrRelayTokenUnknown) {
		t.Fatalf("a swept inbox still resolves: %v", err)
	}
}

var relayTestMAC = func() cloudrelay.SenderMAC {
	m, err := cloudrelay.GenerateSenderMAC(nil)
	if err != nil {
		panic(err)
	}
	return m
}()

// TestRelayFrameTiedToItsInbox (lane CCP-INT finding D9): a frame row can
// only name its own inbox's account and key; the database refuses anything
// else even when the caller's tenant would allow the insert.
func TestRelayFrameTiedToItsInbox(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	now := time.Now()
	a := makeAccount(t, s)
	b := makeAccount(t, s)
	inA, k := registerTestInbox(t, s, a, now)
	frame, _ := cloudrelay.Seal(nil, k.PublicKey(), relayTestMAC, []byte("batch"))
	insert := func(acct, keyID string) error {
		return s.WithAccount(ctx, acct, func(ctx context.Context, tx pgx.Tx) error {
			_, e := tx.Exec(ctx, `INSERT INTO relay_frames (inbox_id, account_id, key_id, ciphertext, size_bytes, expires_at)
				VALUES ($1::uuid, $2::uuid, $3, $4, $5, now() + interval '1 day')`, inA.InboxID, acct, keyID, frame, len(frame))
			return e
		})
	}
	if err := insert(b, inA.KeyID); err == nil {
		t.Fatal("a frame of account B was stored in account A's inbox")
	}
	if err := insert(a, "0000000000000000"); err == nil {
		t.Fatal("a frame under a key the inbox does not hold was stored")
	}
	if err := insert(a, inA.KeyID); err != nil {
		t.Fatalf("the inbox's own frame: %v", err)
	}
}

// TestRelayPullAndAckBoundToTheKey (lane CCP-INT finding D1): two computers on
// one account. Once the second registers its key, the first one's pull and
// ack are refused (ErrRelayKeyElsewhere) and delete nothing; the second
// computer's key serves its own frames only.
func TestRelayPullAndAckBoundToTheKey(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	now := time.Now()
	acct := makeAccount(t, s)
	in1, _ := registerTestInbox(t, s, acct, now)
	in2, k2 := registerTestInbox(t, s, acct, now) // the second computer
	frame, _ := cloudrelay.Seal(nil, k2.PublicKey(), relayTestMAC, []byte("for node 2"))
	lim := store.RelayPutLimits{MaxPendingFrames: 10, MaxPendingBytes: 1 << 20, Retention: cloudrelay.Retention}
	id, _, err := s.PutRelayFrame(ctx, acct, in2.InboxID, in2.KeyID, frame, lim, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PullRelayFrames(ctx, acct, in1.KeyID, 20, 1<<20, cloudrelay.LeaseDuration, now); !errors.Is(err, store.ErrRelayKeyElsewhere) {
		t.Fatalf("node 1 pull: %v", err)
	}
	if n, err := s.AckRelayFrames(ctx, acct, in1.KeyID, []string{id}); !errors.Is(err, store.ErrRelayKeyElsewhere) || n != 0 {
		t.Fatalf("node 1 ack: %d %v", n, err)
	}
	got, err := s.PullRelayFrames(ctx, acct, in2.KeyID, 20, 1<<20, cloudrelay.LeaseDuration, now)
	if err != nil || len(got) != 1 || got[0].FrameID != id {
		t.Fatalf("node 2 pull: %+v %v", got, err)
	}
	if n, err := s.AckRelayFrames(ctx, acct, in2.KeyID, []string{id}); err != nil || n != 1 {
		t.Fatalf("node 2 ack: %d %v", n, err)
	}
}
