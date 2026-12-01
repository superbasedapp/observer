//go:build !sbo_omit_cloud_intelligence

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/cloudrelaysvc"
	"github.com/marmutapp/superbased-observer/internal/cloudsession"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/dbtemplate"
	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/store"
)

func relayTestStore(t *testing.T) *store.Store {
	t.Helper()
	database, err := dbtemplate.Open(context.Background(), db.Options{Path: filepath.Join(t.TempDir(), "o.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	return store.New(database)
}

// fakeRelayService records registrations and can fail them or the revoke.
type fakeRelayService struct {
	registered []string
	failReg    error
	failRevoke error
	revokes    int
}

func (f *fakeRelayService) RelayRegister(_ context.Context, pub string) (cloudgateway.RelayRegistration, error) {
	if f.failReg != nil {
		return cloudgateway.RelayRegistration{}, f.failReg
	}
	f.registered = append(f.registered, pub)
	tok, _ := cloudrelay.NewToken(nil)
	return cloudgateway.RelayRegistration{Token: tok}, nil
}

func (f *fakeRelayService) BootstrapRelayRevoke(context.Context) (cloudgateway.RelayRevokeResult, error) {
	f.revokes++
	if f.failRevoke != nil {
		return cloudgateway.RelayRevokeResult{}, f.failRevoke
	}
	return cloudgateway.RelayRevokeResult{Revoked: true, DeletedFrames: 2}, nil
}

// TestCloudRelayRotateRegistersFirst (lane CCP-INT finding D4): a rotation
// makes the new key and sender secret in memory and registers them first; a
// failed registration leaves the old key and secret stored and working.
func TestCloudRelayRotateRegistersFirst(t *testing.T) {
	ctx := context.Background()
	st := relayTestStore(t)
	sec := cloudRelaySecrets{ks: &keystore.MemStore{}}
	svc := &fakeRelayService{}
	now := time.Now().UTC()
	first, err := enableCloudRelay(ctx, st, sec, svc, false, now)
	if err != nil || !first.Rotated || !first.MAC.Valid() {
		t.Fatalf("first enable: %+v %v", first, err)
	}
	svc.failReg = errors.New("relay down")
	if _, err := enableCloudRelay(ctx, st, sec, svc, true, now.Add(time.Minute)); err == nil {
		t.Fatal("a failed rotation reported success")
	}
	key, mac, ok, err := sec.load()
	if err != nil || !ok || key.KeyID() != first.Key.KeyID() || mac.String() != first.MAC.String() {
		t.Fatalf("after a failed rotation the stored key is %q (want %q), mac kept %v, err %v",
			key.KeyID(), first.Key.KeyID(), mac.String() == first.MAC.String(), err)
	}
	if s, _ := st.GetCloudRelayState(ctx); s.KeyID != first.Key.KeyID() {
		t.Fatalf("the registered key moved to %q", s.KeyID)
	}
	svc.failReg = nil
	second, err := enableCloudRelay(ctx, st, sec, svc, true, now.Add(2*time.Minute))
	if err != nil || second.Key.KeyID() == first.Key.KeyID() || second.MAC.String() == first.MAC.String() {
		t.Fatalf("rotation: %+v %v", second, err)
	}
	if key, _, _, _ := sec.load(); key.KeyID() != second.Key.KeyID() {
		t.Fatal("the new key was not stored after the relay accepted it")
	}
	// Enable without rotate keeps the key and secret.
	third, err := enableCloudRelay(ctx, st, sec, svc, false, now.Add(3*time.Minute))
	if err != nil || third.Rotated || third.Key.KeyID() != second.Key.KeyID() || third.MAC.String() != second.MAC.String() {
		t.Fatalf("re-enable: %+v %v", third, err)
	}
}

// TestCloudRelaySecretsLiveInTheKeystore (finding D5): the key and the sender
// secret are keystore records, never a file; a key file an earlier build
// wrote is moved into the keystore and removed; remove deletes both.
func TestCloudRelaySecretsLiveInTheKeystore(t *testing.T) {
	ks := &keystore.MemStore{}
	legacy := filepath.Join(t.TempDir(), cloudRelayKeyFile)
	old, _ := cloudrelay.GenerateKey(nil)
	if err := os.WriteFile(legacy, []byte(old.MarshalPrivate()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sec := cloudRelaySecrets{ks: ks, legacyKeyPath: legacy}
	key, mac, ok, err := sec.load()
	if err != nil || !ok || key.KeyID() != old.KeyID() || mac.Valid() {
		t.Fatalf("legacy load: %v %v %v", ok, mac.Valid(), err)
	}
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the legacy key file was left on disk")
	}
	if v, err := ks.Get(cloudRelayRecordKey); err != nil || v != old.MarshalPrivate() {
		t.Fatal("the key did not move into the keystore")
	}
	// The next enable adds the sender secret.
	st := relayTestStore(t)
	en, err := enableCloudRelay(context.Background(), st, sec, &fakeRelayService{}, false, time.Now())
	if err != nil || en.Key.KeyID() != old.KeyID() || !en.MAC.Valid() {
		t.Fatalf("enable after migration: %+v %v", en, err)
	}
	if v, err := ks.Get(cloudRelayRecordMAC); err != nil || v != en.MAC.String() {
		t.Fatal("the sender secret was not stored")
	}
	if err := sec.remove(); err != nil {
		t.Fatal(err)
	}
	if names := ks.Names(); len(names) != 0 {
		t.Fatalf("remove left %v", names)
	}
	if !strings.Contains(strings.Join(keystore.ServiceNames(), ","), cloudRelayKeystoreService) {
		t.Fatal("the relay keystore service is not in the keystore services table")
	}
}

// TestCloudRelayDisablePendingRevoke (finding D6): a disable that cannot
// reach the relay turns the relay off here, says a revoke is pending and
// records it; the retry clears it once the relay answers.
func TestCloudRelayDisablePendingRevoke(t *testing.T) {
	ctx := context.Background()
	st := relayTestStore(t)
	sec := cloudRelaySecrets{ks: &keystore.MemStore{}}
	svc := &fakeRelayService{}
	now := time.Now().UTC()
	if err := st.AcceptCloudRelayConsent(ctx, cloudrelay.ConsentVersion, now); err != nil {
		t.Fatal(err)
	}
	if _, err := enableCloudRelay(ctx, st, sec, svc, false, now); err != nil {
		t.Fatal(err)
	}
	svc.failRevoke = errors.New("offline")
	d, err := disableCloudRelay(ctx, st, sec, svc, now.Add(time.Minute))
	if err != nil || d.RemoteErr == nil {
		t.Fatalf("disable: %+v %v", d, err)
	}
	s, _ := st.GetCloudRelayState(ctx)
	if s.PendingRevokeAt.IsZero() || cloudrelay.ConsentLive(s.Consent) {
		t.Fatalf("after an unreachable disable: %+v", s)
	}
	if _, _, ok, _ := sec.load(); ok {
		t.Fatal("the key survived disable")
	}
	if !cloudRelayActive(ctx, st) {
		t.Fatal("the daemon would not retry the pending revoke")
	}
	if done, err := retryCloudRelayRevoke(ctx, st, svc, now.Add(2*time.Minute)); done || err == nil {
		t.Fatalf("retry while offline: %v %v", done, err)
	}
	svc.failRevoke = nil
	if done, err := retryCloudRelayRevoke(ctx, st, svc, now.Add(3*time.Minute)); !done || err != nil {
		t.Fatalf("retry: %v %v", done, err)
	}
	if s, _ := st.GetCloudRelayState(ctx); !s.PendingRevokeAt.IsZero() || cloudRelayActive(ctx, st) {
		t.Fatal("the pending revoke was not cleared")
	}
	if !strings.Contains(cloudRelayLeftoverToken, "add encrypted batches") || strings.Contains(cloudRelayLeftoverToken, "expire on their own") {
		t.Fatal("the leftover-token message is not accurate")
	}
}

// TestCloudRelayEnableViewAddToClaude (findings D3 and the B3 relay half): the
// "Add to Claude" settings carry the destination, the key, the sender MAC
// secret, and name the optional guard posture; the relay URL only when it is
// not the default.
func TestCloudRelayEnableViewAddToClaude(t *testing.T) {
	k, _ := cloudrelay.GenerateKey(nil)
	mac, _ := cloudrelay.GenerateSenderMAC(nil)
	en := cloudRelayEnabled{Key: k, MAC: mac, Registration: cloudgateway.RelayRegistration{Token: "sborl_x"}}
	v := buildCloudRelayEnableView(en, "")
	if v.Env[cloudsession.EnvRelayMAC] != mac.String() || v.Env[cloudsession.EnvRelayKey] != k.PublicKey() ||
		v.Env[cloudsession.EnvDestination] != "relay" || v.OptionalEnv[cloudsession.EnvGuard] != "guard" {
		t.Fatalf("env %+v optional %+v", v.Env, v.OptionalEnv)
	}
	if _, ok := v.Env[cloudsession.EnvRelayURL]; ok {
		t.Fatal("the default relay URL was listed")
	}
	if got := buildCloudRelayEnableView(en, "https://relay.example.test/"); got.Env[cloudsession.EnvRelayURL] != "https://relay.example.test" {
		t.Fatalf("custom relay URL %+v", got.Env)
	}
	var b bytes.Buffer
	printCloudRelayEnable(&b, v)
	for _, want := range []string{cloudsession.EnvRelayMAC + "=" + mac.String(), cloudsession.EnvGuard + "=guard", "never sent to the relay"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the enable text lacks %q:\n%s", want, b.String())
		}
	}
}

// TestCloudRelayPullRecordsRegisteredElsewhere (finding D1): a run the relay
// stopped because its inbox is another key marks it, the gate turns the lane
// off with that reason, the ticker stops spawning, and a new registration
// takes it back.
func TestCloudRelayPullRecordsRegisteredElsewhere(t *testing.T) {
	ctx := context.Background()
	st := relayTestStore(t)
	sec := cloudRelaySecrets{ks: &keystore.MemStore{}}
	now := time.Now().UTC()
	_ = st.AcceptCloudRelayConsent(ctx, cloudrelay.ConsentVersion, now)
	en, err := enableCloudRelay(ctx, st, sec, &fakeRelayService{}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := recordCloudRelayPull(ctx, st, en.Key.KeyID(), cloudrelaysvc.Outcome{ErrorClass: cloudrelaysvc.ClassRegisteredElsewhere}, now); err != nil {
		t.Fatal(err)
	}
	s, _ := st.GetCloudRelayState(ctx)
	if ok, reason := cloudrelay.PullAllowed(cloudRelayPullState(s, en.Key, true, en.MAC, true)); ok || reason != cloudrelay.ReasonElsewhere {
		t.Fatalf("gate (%v, %q)", ok, reason)
	}
	if cloudRelayActive(ctx, st) {
		t.Fatal("the ticker would keep pulling a relay registered elsewhere")
	}
	if _, err := enableCloudRelay(ctx, st, sec, &fakeRelayService{}, false, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !cloudRelayActive(ctx, st) {
		t.Fatal("a new registration did not take the relay back")
	}
}
