package cloudrelaysvc_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/cloudrelaysvc"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/dbtemplate"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// fakeRemote serves frames once, then nothing, and records acks and the key
// id each call named. elsewhere makes it answer as a relay whose active inbox
// is another key.
type fakeRemote struct {
	queue     [][]cloudrelaysvc.Frame
	acked     []string
	keys      []string
	pullFn    func() error
	elsewhere bool
}

func (f *fakeRemote) Pull(_ context.Context, keyID string, _ int) ([]cloudrelaysvc.Frame, error) {
	f.keys = append(f.keys, keyID)
	if f.elsewhere {
		return nil, cloudrelaysvc.ErrRegisteredElsewhere
	}
	if f.pullFn != nil {
		if err := f.pullFn(); err != nil {
			return nil, err
		}
	}
	if len(f.queue) == 0 {
		return nil, nil
	}
	out := f.queue[0]
	f.queue = f.queue[1:]
	return out, nil
}

func (f *fakeRemote) Ack(_ context.Context, keyID string, ids []string) (int64, error) {
	f.keys = append(f.keys, keyID)
	f.acked = append(f.acked, ids...)
	return int64(len(ids)), nil
}

func newStore(t *testing.T) *store.Store {
	t.Helper()
	database, err := dbtemplate.Open(context.Background(), db.Options{Path: filepath.Join(t.TempDir(), "o.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	return store.New(database)
}

// storeLand is the production landing seam (cmd/observer wires the same):
// the relay's own daily landing cap.
func storeLand(s *store.Store) cloudrelaysvc.Land {
	return func(ctx context.Context, env orgcontract.PushEnvelope, tokenID string) (int, error) {
		res, err := s.LandRelayEnvelope(ctx, env, tokenID, cloudrelay.LandingRowsPerDay, time.Now())
		var capErr store.RelayLandingCapError
		if errors.As(err, &capErr) {
			return 0, cloudrelaysvc.ErrLandingCap
		}
		return res.Ingest.ActionsInserted + res.Ingest.TokensInserted, err
	}
}

var testMAC = func() cloudrelay.SenderMAC {
	m, err := cloudrelay.GenerateSenderMAC(nil)
	if err != nil {
		panic(err)
	}
	return m
}()

// sealedBatchMAC seals an envelope the way the VM's shipper does (gzip, seal
// with the sender MAC secret).
func sealedBatchMAC(t *testing.T, pub string, mac cloudrelay.SenderMAC, env orgcontract.PushEnvelope) []byte {
	t.Helper()
	raw, _ := json.Marshal(env)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	frame, err := cloudrelay.Seal(nil, pub, mac, gz.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func sealedBatch(t *testing.T, pub string, env orgcontract.PushEnvelope) []byte {
	return sealedBatchMAC(t, pub, testMAC, env)
}

func cloudEnv(sid string) orgcontract.PushEnvelope {
	return orgcontract.PushEnvelope{
		Sessions: []orgcontract.SessionRow{{ID: sid, Tool: "claude-code", ExecutionLocation: "vendor_cloud", VendorSessionRef: "cse_test"}},
		Actions: []orgcontract.ActionRow{
			{SessionID: sid, SourceEventID: sid + "-a1", Timestamp: "2026-11-30T10:00:00Z", Tool: "claude-code", ActionType: "read_file", Success: true},
			{SessionID: sid, SourceEventID: sid + "-a2", Timestamp: "2026-11-30T10:00:01Z", Tool: "claude-code", ActionType: "run_command", Success: true},
		},
		// A family the node does not land from a sandbox: admitted away.
		Deletions: []orgcontract.PushDeletion{{Table: "sessions", SessionID: "local-1"}},
	}
}

func TestPullLandsThroughTheCloudSessionIngestPath(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	k, _ := cloudrelay.GenerateKey(nil)
	remote := &fakeRemote{queue: [][]cloudrelaysvc.Frame{
		{{ID: "f1", KeyID: k.KeyID(), Ciphertext: sealedBatch(t, k.PublicKey(), cloudEnv("cc-cloud-1"))}},
		{{ID: "f2", Ciphertext: sealedBatch(t, k.PublicKey(), cloudEnv("cc-cloud-1"))}}, // a re-send: deduped
	}}
	out, err := cloudrelaysvc.Pull(ctx, k, testMAC, remote, storeLand(s), storeLedger{s}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Frames != 2 || out.Rows != 2 || out.Rejected != 0 || out.Kept != 0 || out.Acked != 2 || out.ErrorClass != "" {
		t.Fatalf("outcome %+v", out)
	}
	if len(remote.acked) != 2 {
		t.Fatalf("acked %v", remote.acked)
	}
	for _, kid := range remote.keys {
		if kid != k.KeyID() {
			t.Fatalf("a call named key %q, want the node's own %q", kid, k.KeyID())
		}
	}
	via, err := s.SessionReportedVia(ctx, "cc-cloud-1")
	if err != nil || via != cloudrelay.LandingTokenID(k.KeyID()) {
		t.Fatalf("session tagged %q (%v)", via, err)
	}
	ex, err := s.LoadSessionExecution(ctx, "cc-cloud-1")
	if err != nil || ex.ExecutionLocation != "vendor_cloud" {
		t.Fatalf("execution %+v %v", ex, err)
	}
}

func TestPullRejectsUnreadableFrames(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	k, _ := cloudrelay.GenerateKey(nil)
	good := sealedBatch(t, k.PublicKey(), cloudEnv("cc-ok"))
	tampered := append([]byte(nil), good...)
	tampered[len(tampered)-3] ^= 0x40
	notABatch, _ := cloudrelay.Seal(nil, k.PublicKey(), testMAC, []byte("not json at all"))
	remote := &fakeRemote{queue: [][]cloudrelaysvc.Frame{{
		{ID: "tampered", Ciphertext: tampered},
		{ID: "garbage", Ciphertext: notABatch},
		{ID: "good", Ciphertext: good},
	}}}
	out, err := cloudrelaysvc.Pull(ctx, k, testMAC, remote, storeLand(s), storeLedger{s}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Rejected != 2 || out.Rows != 2 || out.Acked != 3 || len(out.Events) != 2 {
		t.Fatalf("outcome %+v", out)
	}
}

// TestPullNeverAcksAnotherKeysFrame (lane CCP-INT finding D1): two nodes on
// one account. A frame sealed to (or filed under) another key is never
// opened and never acked (acking deletes it on the relay, which would destroy
// the other computer's batch); the run stops and reports registered
// elsewhere. A relay that answers its inbox is another key stops it too.
func TestPullNeverAcksAnotherKeysFrame(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	mine, _ := cloudrelay.GenerateKey(nil)
	other, _ := cloudrelay.GenerateKey(nil)
	for _, c := range []struct {
		name  string
		frame cloudrelaysvc.Frame
	}{
		{"sealed to the other key", cloudrelaysvc.Frame{ID: "f1", Ciphertext: sealedBatch(t, other.PublicKey(), cloudEnv("cc-x"))}},
		{"filed under the other key", cloudrelaysvc.Frame{ID: "f2", KeyID: other.KeyID(), Ciphertext: sealedBatch(t, mine.PublicKey(), cloudEnv("cc-x"))}},
	} {
		remote := &fakeRemote{queue: [][]cloudrelaysvc.Frame{{c.frame}}}
		out, err := cloudrelaysvc.Pull(ctx, mine, testMAC, remote, storeLand(s), storeLedger{s}, nil)
		if !errors.Is(err, cloudrelaysvc.ErrRegisteredElsewhere) || out.ErrorClass != cloudrelaysvc.ClassRegisteredElsewhere {
			t.Fatalf("%s: err %v outcome %+v", c.name, err, out)
		}
		if len(remote.acked) != 0 || out.Rows != 0 || out.Kept != 1 {
			t.Fatalf("%s: acked %v outcome %+v", c.name, remote.acked, out)
		}
	}
	remote := &fakeRemote{elsewhere: true}
	out, err := cloudrelaysvc.Pull(ctx, mine, testMAC, remote, storeLand(s), storeLedger{s}, nil)
	if !errors.Is(err, cloudrelaysvc.ErrRegisteredElsewhere) || out.ErrorClass != cloudrelaysvc.ClassRegisteredElsewhere || len(remote.acked) != 0 {
		t.Fatalf("relay says elsewhere: %v %+v", err, out)
	}
}

// TestPullRejectsFramesWithoutTheSenderMAC (finding D3): a frame sealed to
// the node's public key by someone without the cloud environment's sender
// secret opens but is refused: acked as rejected, audited, nothing lands.
func TestPullRejectsFramesWithoutTheSenderMAC(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	k, _ := cloudrelay.GenerateKey(nil)
	forger, _ := cloudrelay.GenerateSenderMAC(nil)
	remote := &fakeRemote{queue: [][]cloudrelaysvc.Frame{{
		{ID: "forged", Ciphertext: sealedBatchMAC(t, k.PublicKey(), forger, cloudEnv("cc-forged"))},
	}}}
	out, err := cloudrelaysvc.Pull(ctx, k, testMAC, remote, storeLand(s), storeLedger{s}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Rows != 0 || out.Rejected != 1 || out.RejectedMAC != 1 || len(remote.acked) != 1 ||
		len(out.Events) != 1 || out.Events[0].Reason != cloudrelaysvc.ReasonSenderMAC {
		t.Fatalf("outcome %+v acked %v", out, remote.acked)
	}
	if via, _ := s.SessionReportedVia(ctx, "cc-forged"); via != "" {
		t.Fatal("a forged frame landed")
	}
}

// TestPullDropsFramesOverTheLandingCap (finding D2): a frame that would cross
// the relay's landing cap is dropped (acked, audited, counted), never left on
// the relay to jam the inbox; a frame that lands keeps going after it.
func TestPullDropsFramesOverTheLandingCap(t *testing.T) {
	ctx := context.Background()
	k, _ := cloudrelay.GenerateKey(nil)
	remote := &fakeRemote{queue: [][]cloudrelaysvc.Frame{{
		{ID: "a", Ciphertext: sealedBatch(t, k.PublicKey(), cloudEnv("cc-a"))},
		{ID: "b", Ciphertext: sealedBatch(t, k.PublicKey(), cloudEnv("cc-b"))},
	}}}
	n := 0
	land := func(context.Context, orgcontract.PushEnvelope, string) (int, error) {
		n++
		if n == 1 {
			return 0, cloudrelaysvc.ErrLandingCap
		}
		return 2, nil
	}
	out, err := cloudrelaysvc.Pull(ctx, k, testMAC, remote, land, newMemLedger(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Dropped != 1 || out.Rows != 2 || len(remote.acked) != 2 || out.Kept != 0 ||
		len(out.Events) != 1 || out.Events[0].Reason != cloudrelaysvc.ReasonLandingCap {
		t.Fatalf("outcome %+v acked %v", out, remote.acked)
	}
}

func TestPullKeepsFramesWhenLandingFails(t *testing.T) {
	ctx := context.Background()
	k, _ := cloudrelay.GenerateKey(nil)
	remote := &fakeRemote{queue: [][]cloudrelaysvc.Frame{{
		{ID: "a", Ciphertext: sealedBatch(t, k.PublicKey(), cloudEnv("cc-a"))},
		{ID: "b", Ciphertext: sealedBatch(t, k.PublicKey(), cloudEnv("cc-b"))},
	}}}
	r := &fakeRemote{queue: append([][]cloudrelaysvc.Frame(nil), remote.queue...)}
	out, err := cloudrelaysvc.Pull(ctx, k, testMAC, r, func(context.Context, orgcontract.PushEnvelope, string) (int, error) {
		return 0, errors.New("disk full")
	}, newMemLedger(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Kept != 2 || out.Acked != 0 || len(r.acked) != 0 || out.ErrorClass != cloudrelaysvc.ClassLand {
		t.Fatalf("outcome %+v acked %v", out, r.acked)
	}
}

func TestPullNeedsAKeyAndReportsPullErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := cloudrelaysvc.Pull(ctx, cloudrelay.KeyPair{}, testMAC, &fakeRemote{}, nil, newMemLedger(), nil); err == nil {
		t.Fatal("pulled without a key")
	}
	k, _ := cloudrelay.GenerateKey(nil)
	if _, err := cloudrelaysvc.Pull(ctx, k, cloudrelay.SenderMAC{}, &fakeRemote{}, nil, newMemLedger(), nil); err == nil {
		t.Fatal("pulled without a sender MAC secret")
	}
	out, err := cloudrelaysvc.Pull(ctx, k, testMAC, &fakeRemote{pullFn: func() error { return errors.New("offline") }}, nil, newMemLedger(), nil)
	if err == nil || out.ErrorClass != cloudrelaysvc.ClassPull {
		t.Fatalf("pull error: %+v %v", out, err)
	}
}
