//go:build !sbo_omit_cloud_intelligence

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// cloud_relay_core.go holds the node relay's secrets and the enable / disable
// steps, apart from the cobra commands so each rule is testable (lane
// CCP-INT findings D3, D4, D5, D6):
//
//   - the relay private key and the sender MAC secret live in the node
//     keystore (OS keychain first, a hardened 0600 file fallback), ONE owner:
//     cloudRelaySecrets. A cloud-relay.key file an earlier build wrote is
//     moved into the keystore on first read and removed.
//   - enable registers a NEW key with the relay before it replaces anything:
//     the old key and secret stay in the keystore until the registration
//     succeeded.
//   - disable that cannot reach the relay records a pending revoke, which the
//     next `cloud relay pull` (the daemon ticker's child) retries.

// The keystore service and its two records.
const (
	cloudRelayKeystoreService = "sbo-cloud-relay-v1"
	cloudRelayRecordKey       = "relay-private-key"
	cloudRelayRecordMAC       = "relay-sender-mac"
)

// cloudRelayKeystore opens the node relay's keystore. A variable only so a
// test can hand in a memory store.
var cloudRelayKeystore = func(cfg config.Config) keystore.Store {
	return keystore.Open(cloudRelayKeystoreService, filepath.Join(cloudCredDir(cfg), "relay-keys"), nil)
}

// cloudRelaySecrets is the ONE owner of the relay key and sender MAC secret.
type cloudRelaySecrets struct {
	ks keystore.Store
	// legacyKeyPath is the owner-only file an earlier build kept the key in.
	legacyKeyPath string
}

// load returns the key and the sender MAC secret. keyOK is false when there
// is no key; mac may be invalid for a key migrated from the legacy file (the
// caller generates one at the next enable).
func (r cloudRelaySecrets) load() (key cloudrelay.KeyPair, mac cloudrelay.SenderMAC, keyOK bool, err error) {
	raw, err := r.ks.Get(cloudRelayRecordKey)
	switch {
	case errors.Is(err, keystore.ErrNotFound):
		key, keyOK, err = r.migrateLegacy()
		if err != nil || !keyOK {
			return cloudrelay.KeyPair{}, cloudrelay.SenderMAC{}, false, err
		}
	case err != nil:
		return cloudrelay.KeyPair{}, cloudrelay.SenderMAC{}, false, fmt.Errorf("relay key: %w", err)
	default:
		if key, err = cloudrelay.ParsePrivate(raw); err != nil {
			return cloudrelay.KeyPair{}, cloudrelay.SenderMAC{}, false, fmt.Errorf("relay key in the keystore: %w", err)
		}
	}
	// From here a key is held (keyOK true in every return below that
	// carries one).
	macRaw, err := r.ks.Get(cloudRelayRecordMAC)
	switch {
	case errors.Is(err, keystore.ErrNotFound):
		return key, cloudrelay.SenderMAC{}, true, nil
	case err != nil:
		return cloudrelay.KeyPair{}, cloudrelay.SenderMAC{}, false, fmt.Errorf("relay sender secret: %w", err)
	}
	if mac, err = cloudrelay.ParseSenderMAC(macRaw); err != nil {
		return cloudrelay.KeyPair{}, cloudrelay.SenderMAC{}, false, fmt.Errorf("relay sender secret in the keystore: %w", err)
	}
	return key, mac, true, nil
}

// migrateLegacy moves a cloud-relay.key file into the keystore and removes it.
func (r cloudRelaySecrets) migrateLegacy() (cloudrelay.KeyPair, bool, error) {
	if r.legacyKeyPath == "" {
		return cloudrelay.KeyPair{}, false, nil
	}
	b, err := os.ReadFile(r.legacyKeyPath)
	if errors.Is(err, os.ErrNotExist) {
		return cloudrelay.KeyPair{}, false, nil
	}
	if err != nil {
		return cloudrelay.KeyPair{}, false, fmt.Errorf("read relay key file: %w", err)
	}
	k, err := cloudrelay.ParsePrivate(string(b))
	if err != nil {
		return cloudrelay.KeyPair{}, false, fmt.Errorf("relay key file %s: %w", r.legacyKeyPath, err)
	}
	if err := r.ks.Set(cloudRelayRecordKey, k.MarshalPrivate()); err != nil {
		return cloudrelay.KeyPair{}, false, fmt.Errorf("move the relay key into the keystore: %w", err)
	}
	_ = os.Remove(r.legacyKeyPath)
	return k, true, nil
}

// save stores both secrets (the key first, so a half-written pair never names
// a key that is not there).
func (r cloudRelaySecrets) save(k cloudrelay.KeyPair, mac cloudrelay.SenderMAC) error {
	if err := r.ks.Set(cloudRelayRecordKey, k.MarshalPrivate()); err != nil {
		return fmt.Errorf("store the relay key: %w", err)
	}
	if err := r.ks.Set(cloudRelayRecordMAC, mac.String()); err != nil {
		return fmt.Errorf("store the relay sender secret: %w", err)
	}
	return nil
}

// remove deletes both secrets and any legacy file.
func (r cloudRelaySecrets) remove() error {
	var errs []error
	for _, rec := range []string{cloudRelayRecordKey, cloudRelayRecordMAC} {
		if err := r.ks.Delete(rec); err != nil && !errors.Is(err, keystore.ErrNotFound) {
			errs = append(errs, err)
		}
	}
	if r.legacyKeyPath != "" {
		if err := os.Remove(r.legacyKeyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// cloudRelayRegistrar is the gateway's register call.
type cloudRelayRegistrar interface {
	RelayRegister(ctx context.Context, publicKey string) (cloudgateway.RelayRegistration, error)
}

// cloudRelayRevoker is the gateway's (ungated) revoke call.
type cloudRelayRevoker interface {
	BootstrapRelayRevoke(ctx context.Context) (cloudgateway.RelayRevokeResult, error)
}

// cloudRelayEnabled is what enableCloudRelay did.
type cloudRelayEnabled struct {
	Key          cloudrelay.KeyPair
	MAC          cloudrelay.SenderMAC
	Registration cloudgateway.RelayRegistration
	Rotated      bool
}

// enableCloudRelay registers this computer's relay key (finding D4: a NEW key
// and sender secret are made in memory and registered FIRST; only when the
// relay accepted them do they replace the stored ones, so a failed rotation
// leaves the old key and secret working). The consent is recorded by the
// caller before.
func enableCloudRelay(ctx context.Context, st *store.Store, sec cloudRelaySecrets, reg cloudRelayRegistrar, rotate bool, now time.Time) (cloudRelayEnabled, error) {
	key, mac, ok, err := sec.load()
	if err != nil {
		return cloudRelayEnabled{}, err
	}
	out := cloudRelayEnabled{Key: key, MAC: mac}
	if !ok || rotate {
		if out.Key, err = cloudrelay.GenerateKey(nil); err != nil {
			return cloudRelayEnabled{}, err
		}
		if out.MAC, err = cloudrelay.GenerateSenderMAC(nil); err != nil {
			return cloudRelayEnabled{}, err
		}
		out.Rotated = true
	} else if !mac.Valid() {
		// A key moved from an earlier build's file has no sender secret yet.
		if out.MAC, err = cloudrelay.GenerateSenderMAC(nil); err != nil {
			return cloudRelayEnabled{}, err
		}
	}
	out.Registration, err = reg.RelayRegister(ctx, out.Key.PublicKey())
	if err != nil {
		return cloudRelayEnabled{}, fmt.Errorf("register the relay key: %w (sign in first with `observer cloud login`); the earlier key, if any, is unchanged", err)
	}
	if out.Rotated || !mac.Valid() {
		if err := sec.save(out.Key, out.MAC); err != nil {
			return cloudRelayEnabled{}, fmt.Errorf("%w: the relay now expects a key this computer could not store; run `observer cloud relay enable --rotate` again", err)
		}
	}
	if err := st.SetCloudRelayRegistered(ctx, out.Key.KeyID(), out.Key.PublicKey(), now); err != nil {
		return cloudRelayEnabled{}, err
	}
	return out, nil
}

// cloudRelayDisabled is what disableCloudRelay did.
type cloudRelayDisabled struct {
	Result cloudgateway.RelayRevokeResult
	// RemoteErr is why the relay could not be reached (a pending revoke was
	// recorded, finding D6).
	RemoteErr error
}

// disableCloudRelay turns the relay off: the relay first (the token dies and
// waiting batches go), then this computer (consent revoked, secrets deleted)
// whatever the relay answered. A relay that could not be reached leaves a
// pending revoke, retried by retryCloudRelayRevoke.
func disableCloudRelay(ctx context.Context, st *store.Store, sec cloudRelaySecrets, rv cloudRelayRevoker, now time.Time) (cloudRelayDisabled, error) {
	res, remoteErr := rv.BootstrapRelayRevoke(ctx)
	if err := st.RevokeCloudRelay(ctx, now, remoteErr != nil); err != nil {
		return cloudRelayDisabled{}, err
	}
	if err := sec.remove(); err != nil {
		return cloudRelayDisabled{}, fmt.Errorf("delete the relay key: %w", err)
	}
	return cloudRelayDisabled{Result: res, RemoteErr: remoteErr}, nil
}

// retryCloudRelayRevoke retries a pending revoke; it does nothing when none is
// pending. done reports that the relay answered and the pending mark cleared.
func retryCloudRelayRevoke(ctx context.Context, st *store.Store, rv cloudRelayRevoker, now time.Time) (done bool, err error) {
	s, err := st.GetCloudRelayState(ctx)
	if err != nil || s.PendingRevokeAt.IsZero() {
		return false, err
	}
	if _, err := rv.BootstrapRelayRevoke(ctx); err != nil {
		return false, err
	}
	return true, st.ClearCloudRelayPendingRevoke(ctx, now)
}
