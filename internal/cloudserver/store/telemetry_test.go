package store_test

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/cloudtestpg"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// newTelemetryStore binds the store to sbci_api, the role the serve process
// runs the lane as, so every test here also proves fork-track step F001's grants.
func newTelemetryStore(t *testing.T) *store.Store {
	t.Helper()
	pool := cloudtestpg.NewDB(t)
	s, err := store.NewForRole(pool, store.RoleAPI)
	if err != nil {
		t.Fatalf("NewForRole: %v", err)
	}
	return s
}

// goldenEnvelope loads the contract's golden sample batch (five baseline
// events) re-keyed to installID, batch and a seq base.
func goldenEnvelope(t *testing.T, installID, batch string, seqBase int64) *contract.Envelope {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "telemetry", "contract", "golden", "sample_batch.json.gz"))
	if err != nil {
		t.Fatalf("open golden: %v", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	var env contract.Envelope
	if err := json.NewDecoder(gz).Decode(&env); err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	env.InstallID, env.BatchUUID = installID, batch
	for i := range env.Events {
		env.Events[i].InstallID = installID
		env.Events[i].Seq = seqBase + int64(i)
	}
	env.SeqStart, env.SeqEnd = seqBase, seqBase+int64(len(env.Events)-1)
	if err := contract.ValidateEnvelope(&env); err != nil {
		t.Fatalf("golden envelope invalid after re-key: %v", err)
	}
	return &env
}

func telemetryExchange(t *testing.T, s *store.Store, pub ed25519.PublicKey, now time.Time) store.TelemetryExchangeResult {
	t.Helper()
	ctx := context.Background()
	nonce, err := s.MintNonce(ctx, time.Minute, now)
	if err != nil {
		t.Fatalf("MintNonce: %v", err)
	}
	res, err := s.TelemetryExchange(ctx, store.TelemetryExchangeInput{PublicKey: pub, RawNonce: nonce, Now: now})
	if err != nil {
		t.Fatalf("TelemetryExchange: %v", err)
	}
	return res
}

func TestTelemetryExchangeDerivesStableInstall(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	pub, _, _ := ed25519.GenerateKey(nil)

	first := telemetryExchange(t, s, pub, now)
	want := store.TelemetryInstallID(store.Thumbprint(pub))
	if first.InstallID != want || !first.Created || first.Tier != contract.TierBaseline {
		t.Fatalf("first exchange = %+v; want install %s created at baseline", first, want)
	}
	second := telemetryExchange(t, s, pub, now)
	if second.InstallID != first.InstallID || second.Created || second.Token == first.Token {
		t.Fatalf("second exchange = %+v; want same install, not created, fresh token", second)
	}

	// A nonce is single-use.
	nonce, _ := s.MintNonce(ctx, time.Minute, now)
	if _, err := s.TelemetryExchange(ctx, store.TelemetryExchangeInput{PublicKey: pub, RawNonce: nonce, Now: now}); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if _, err := s.TelemetryExchange(ctx, store.TelemetryExchangeInput{PublicKey: pub, RawNonce: nonce, Now: now}); !errors.Is(err, store.ErrNonceInvalid) {
		t.Fatalf("reused nonce err = %v; want ErrNonceInvalid", err)
	}

	p, err := s.IntrospectTelemetryToken(ctx, first.Token, now)
	if err != nil || !p.Valid || p.InstallID != first.InstallID || string(p.PublicKey) != string(pub) {
		t.Fatalf("introspect = %+v, %v", p, err)
	}
	if p, err := s.IntrospectTelemetryToken(ctx, first.Token, now.Add(2*time.Hour)); err != nil || p.Valid {
		t.Fatalf("expired token introspect = %+v, %v; want Valid=false", p, err)
	}
	if _, err := s.IntrospectTelemetryToken(ctx, "not-a-token", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown token err = %v; want ErrNotFound", err)
	}
}

func TestTelemetryNewInstallCap(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		pub, _, _ := ed25519.GenerateKey(nil)
		nonce, _ := s.MintNonce(ctx, time.Minute, now)
		_, err := s.TelemetryExchange(ctx, store.TelemetryExchangeInput{PublicKey: pub, RawNonce: nonce, NewInstallsPerHour: 2, Now: now})
		if i < 2 && err != nil {
			t.Fatalf("install %d: %v", i, err)
		}
		if i == 2 && !errors.Is(err, store.ErrTelemetryInstallCap) {
			t.Fatalf("third install err = %v; want ErrTelemetryInstallCap", err)
		}
	}
}

func TestTelemetryJTIReplay(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	pub, _, _ := ed25519.GenerateKey(nil)
	ex := telemetryExchange(t, s, pub, now)
	if replay, err := s.RecordTelemetryJTI(ctx, ex.InstallID, "jti-1", now.Add(time.Minute), now); err != nil || replay {
		t.Fatalf("first jti: replay=%v err=%v", replay, err)
	}
	if replay, err := s.RecordTelemetryJTI(ctx, ex.InstallID, "jti-1", now.Add(time.Minute), now); err != nil || !replay {
		t.Fatalf("second jti: replay=%v err=%v; want replay", replay, err)
	}
	// Expired entry is reusable.
	later := now.Add(2 * time.Minute)
	if replay, err := s.RecordTelemetryJTI(ctx, ex.InstallID, "jti-1", later.Add(time.Minute), later); err != nil || replay {
		t.Fatalf("expired jti reuse: replay=%v err=%v", replay, err)
	}
}

func TestTelemetryIngestDedupeAndForeignBatch(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	pubA, _, _ := ed25519.GenerateKey(nil)
	pubB, _, _ := ed25519.GenerateKey(nil)
	a := telemetryExchange(t, s, pubA, now)
	b := telemetryExchange(t, s, pubB, now)

	const batch = "0b5c3d1e-1111-4222-8333-444455550001"
	res, err := s.IngestTelemetry(ctx, a.InstallID, goldenEnvelope(t, a.InstallID, batch, 1), now)
	if err != nil || res.Accepted != 5 || res.Duplicate || res.LastSeq != 5 {
		t.Fatalf("ingest = %+v, %v; want 5 accepted, last_seq 5", res, err)
	}
	res, err = s.IngestTelemetry(ctx, a.InstallID, goldenEnvelope(t, a.InstallID, batch, 1), now)
	if err != nil || !res.Duplicate || res.Accepted != 0 || res.LastSeq != 5 {
		t.Fatalf("re-ingest = %+v, %v; want duplicate", res, err)
	}
	if _, err := s.IngestTelemetry(ctx, b.InstallID, goldenEnvelope(t, b.InstallID, batch, 1), now); !errors.Is(err, store.ErrTelemetryBatchForeign) {
		t.Fatalf("foreign batch err = %v; want ErrTelemetryBatchForeign", err)
	}

	v, err := s.TelemetrySelfView(ctx, a.InstallID, true, 0)
	if err != nil {
		t.Fatalf("self view: %v", err)
	}
	if v.Batches != 1 || len(v.Rows) != 5 || len(v.Events) != 5 {
		t.Fatalf("self view = %d batches, %d rows, %d event kinds; want 1/5/5", v.Batches, len(v.Rows), len(v.Events))
	}
	// B sees none of A's rows.
	vb, err := s.TelemetrySelfView(ctx, b.InstallID, true, 0)
	if err != nil || vb.Batches != 0 || len(vb.Rows) != 0 {
		t.Fatalf("other install view = %+v, %v; want empty", vb, err)
	}
}

func TestTelemetryTierAndDeepPurge(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	pub, _, _ := ed25519.GenerateKey(nil)
	ex := telemetryExchange(t, s, pub, now)

	if _, err := s.SetTelemetryTier(ctx, ex.InstallID, contract.TierDeep, ""); !errors.Is(err, store.ErrTelemetryBadTier) {
		t.Fatalf("deep without digest err = %v; want ErrTelemetryBadTier", err)
	}
	if _, err := s.SetTelemetryTier(ctx, ex.InstallID, "bogus", ""); !errors.Is(err, store.ErrTelemetryBadTier) {
		t.Fatalf("bogus tier err = %v", err)
	}
	if _, err := s.SetTelemetryTier(ctx, ex.InstallID, contract.TierDeep, contract.DeepDisclosureDigest()); err != nil {
		t.Fatalf("set deep: %v", err)
	}
	env := goldenEnvelope(t, ex.InstallID, "0b5c3d1e-1111-4222-8333-444455550002", 10)
	env.Events = append(env.Events, contract.Event{
		Event: contract.EventDiagCommand, EventVersion: 1, SchemaVersion: env.Events[0].SchemaVersion,
		TS: env.Events[0].TS, InstallID: ex.InstallID, Seq: 99,
		Classification: contract.ClassPseudonymized, Purpose: contract.PurposeFeature,
		Fields: map[string]any{"tool_name": "shell", "argv_trunc": "go test ./...", "exit": 0},
	})
	env.EventCount, env.SeqEnd = len(env.Events), 99
	if _, err := s.IngestTelemetry(ctx, ex.InstallID, env, now); err != nil {
		t.Fatalf("ingest with deep event: %v", err)
	}
	purged, err := s.SetTelemetryTier(ctx, ex.InstallID, contract.TierUsage, "")
	if err != nil || purged != 1 {
		t.Fatalf("downgrade purged=%d err=%v; want 1 deep event purged", purged, err)
	}
	v, _ := s.TelemetrySelfView(ctx, ex.InstallID, false, 0)
	if v.Tier != contract.TierBaseline {
		t.Fatalf("tier after usage downgrade = %q; want baseline (usage alias)", v.Tier)
	}
}

func TestTelemetryDeleteAndRevoke(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	pub, _, _ := ed25519.GenerateKey(nil)
	ex := telemetryExchange(t, s, pub, now)
	if _, err := s.IngestTelemetry(ctx, ex.InstallID, goldenEnvelope(t, ex.InstallID, "0b5c3d1e-1111-4222-8333-444455550003", 1), now); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := s.QuarantineTelemetry(ctx, ex.InstallID, "bad_schema", 42); err != nil {
		t.Fatalf("quarantine: %v", err)
	}
	d, err := s.DeleteTelemetryInstall(ctx, ex.InstallID)
	if err != nil || d.Events != 5 || d.Batches != 1 || d.Quarantine != 1 || d.Tokens != 1 || d.Install != 1 {
		t.Fatalf("delete = %+v, %v; want 5/1/1/1/1", d, err)
	}
	if _, err := s.TelemetrySelfView(ctx, ex.InstallID, false, 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("view after delete err = %v; want ErrNotFound", err)
	}

	// Revoke: tokens die, and the same key can no longer exchange.
	ex2 := telemetryExchange(t, s, pub, now) // fresh install after delete
	if err := s.RevokeTelemetryInstall(ctx, ex2.InstallID, now); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if p, err := s.IntrospectTelemetryToken(ctx, ex2.Token, now); err != nil || p.Valid {
		t.Fatalf("token after revoke = %+v, %v; want invalid", p, err)
	}
	nonce, _ := s.MintNonce(ctx, time.Minute, now)
	if _, err := s.TelemetryExchange(ctx, store.TelemetryExchangeInput{PublicKey: pub, RawNonce: nonce, Now: now}); !errors.Is(err, store.ErrTelemetryInstallRevoked) {
		t.Fatalf("exchange after revoke err = %v; want ErrTelemetryInstallRevoked", err)
	}
}

func TestTelemetrySweep(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	pubIdle, _, _ := ed25519.GenerateKey(nil)
	pubOld, _, _ := ed25519.GenerateKey(nil)
	old := now.Add(-store.TelemetryEventRetention - 24*time.Hour)
	idle := telemetryExchange(t, s, pubIdle, old)
	o := telemetryExchange(t, s, pubOld, old)
	if _, err := s.IngestTelemetry(ctx, o.InstallID, goldenEnvelope(t, o.InstallID, "0b5c3d1e-1111-4222-8333-444455550004", 1), old); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	r, err := s.SweepTelemetry(ctx, now)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if r.Events != 5 || r.Batches != 1 || r.Tokens != 2 || r.IdleInstalls < 1 {
		t.Fatalf("sweep = %+v; want 5 events, 1 batch, 2 tokens, the idle install", r)
	}
	if _, err := s.TelemetrySelfView(ctx, idle.InstallID, false, 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("idle install survived the sweep: %v", err)
	}
}

// TestTelemetryLaunchUsage (Step 5.9): the self view splits sessions and
// tokens by the contract 1.3.0 launch tag; untagged events count separately.
func TestTelemetryLaunchUsage(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	pub, _, _ := ed25519.GenerateKey(nil)
	ex := telemetryExchange(t, s, pub, now)
	env := goldenEnvelope(t, ex.InstallID, "0b5c3d1e-1111-4222-8333-444455550009", 1)
	env.Events[0].Fields["launch"] = "in_app" // session_start
	tok := contract.Event{
		Event: contract.EventTokenUse, EventVersion: 1, SchemaVersion: env.Events[0].SchemaVersion,
		TS: env.Events[0].TS, InstallID: ex.InstallID, Seq: 50,
		Classification: contract.ClassSystemMeta, Purpose: contract.PurposeBusiness,
		Fields: map[string]any{"model_tier": "frontier", "role": "assistant", "tokens_in": 100, "tokens_out": 40, "cache_read": 0, "launch": "in_app"},
	}
	env.Events = append(env.Events, tok)
	env.EventCount, env.SeqEnd = len(env.Events), 50
	if err := contract.ValidateEnvelope(env); err != nil {
		t.Fatalf("envelope: %v", err)
	}
	if _, err := s.IngestTelemetry(ctx, ex.InstallID, env, now); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	v, err := s.TelemetrySelfView(ctx, ex.InstallID, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := v.Launch["in_app"]; got.Sessions != 1 || got.Tokens != 140 {
		t.Fatalf("in_app usage = %+v; want 1 session, 140 tokens (launch map %v)", got, v.Launch)
	}
}
