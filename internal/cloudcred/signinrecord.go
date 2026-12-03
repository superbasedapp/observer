package cloudcred

import (
	"errors"
	"fmt"
	"os"

	"github.com/marmutapp/superbased-observer/internal/keystore"
)

// SignInRecordStore is implemented by every Store this package returns: it
// keeps the NON-SECRET sign-in record beside the API token (the kind of
// sign-in, the token's expiry, whether the cloud renews it and why it ended;
// internal/cloudsignin owns the format, this package stores it opaque). It is
// a separate, optional interface so a caller's own Store (a test fake) need
// not grow; callers type-assert and treat a store without it as "no record".
//
// The record is scoped to the host exactly like the API token, is written
// under the same credential lock, and Clear removes it with the token.
type SignInRecordStore interface {
	// SaveSignInRecord replaces the record.
	SaveSignInRecord(record string) error
	// LoadSignInRecord returns the record, or ErrNotFound when none is stored.
	LoadSignInRecord() (string, error)
}

var (
	_ SignInRecordStore = (*keychainStore)(nil)
	_ SignInRecordStore = (*fileStore)(nil)
	_ SignInRecordStore = failClosedStore{}
)

// SaveSignInRecord implements SignInRecordStore.
func (s *keychainStore) SaveSignInRecord(record string) error {
	if err := s.setScoped(recSignIn, record); err != nil {
		return fmt.Errorf("cloudcred.SaveSignInRecord: %w", err)
	}
	return nil
}

// LoadSignInRecord implements SignInRecordStore. A record is never adopted
// from a legacy unscoped slot: none was ever written there.
func (s *keychainStore) LoadSignInRecord() (string, error) {
	return s.get(recordName(recSignIn, s.host), "LoadSignInRecord")
}

// SaveSignInRecord implements SignInRecordStore.
func (s *fileStore) SaveSignInRecord(record string) error {
	return withCredentialLock(s.dir, func() error { return s.write(recordName(recSignIn, s.host), []byte(record)) })
}

// LoadSignInRecord implements SignInRecordStore.
func (s *fileStore) LoadSignInRecord() (string, error) {
	b, err := s.read(recordName(recSignIn, s.host))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// SaveSignInRecord implements SignInRecordStore: nothing is stored here.
func (failClosedStore) SaveSignInRecord(string) error { return ErrInsecureFallbackUnavailable }

// LoadSignInRecord implements SignInRecordStore.
func (failClosedStore) LoadSignInRecord() (string, error) {
	return "", ErrInsecureFallbackUnavailable
}

// WorkOSRefreshClearer is implemented by every Store this package returns:
// it removes this host's WorkOS refresh material (and the legacy unscoped
// record the scoped read would otherwise adopt) and nothing else. A
// browser-connected sign-in calls it, so WorkOS material left from an
// earlier `observer cloud login` can never renew, or switch, the machine
// (RELAY-LT-1 review M2). Optional, like SignInRecordStore.
type WorkOSRefreshClearer interface {
	// ClearWorkOSRefresh removes the WorkOS refresh; none stored is not an
	// error.
	ClearWorkOSRefresh() error
}

var (
	_ WorkOSRefreshClearer = (*keychainStore)(nil)
	_ WorkOSRefreshClearer = (*fileStore)(nil)
	_ WorkOSRefreshClearer = failClosedStore{}
)

// ClearWorkOSRefresh implements WorkOSRefreshClearer.
func (s *keychainStore) ClearWorkOSRefresh() error {
	dir, err := keychainCoordDir()
	if err != nil {
		return err
	}
	return withCredentialLock(dir, func() error {
		var errs []error
		for _, rec := range workOSRefreshRecords(dir, s.host) {
			if err := keystore.KeyringDelete(ServiceName, rec); err != nil && !errors.Is(err, keystore.ErrKeyringNotFound) {
				errs = append(errs, err)
			}
		}
		if len(errs) > 0 {
			return fmt.Errorf("cloudcred.ClearWorkOSRefresh: %w", errors.Join(errs...))
		}
		return nil
	})
}

// ClearWorkOSRefresh implements WorkOSRefreshClearer.
func (s *fileStore) ClearWorkOSRefresh() error {
	return withCredentialLock(s.dir, func() error {
		var errs []error
		for _, rec := range workOSRefreshRecords(s.dir, s.host) {
			if err := os.Remove(s.path(rec)); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		if len(errs) > 0 {
			return fmt.Errorf("cloudcred.fileStore.ClearWorkOSRefresh: %w", errors.Join(errs...))
		}
		return nil
	})
}

// ClearWorkOSRefresh implements WorkOSRefreshClearer: nothing is stored here.
func (failClosedStore) ClearWorkOSRefresh() error { return nil }

// workOSRefreshRecords names the host's scoped WorkOS refresh record, and
// the legacy unscoped one when the scoped read would adopt it for this host
// (no legacy claim yet, or the claim is this host's; adoption.go): a legacy
// record another host claimed is that host's and stays. Called under the
// credential lock.
func workOSRefreshRecords(coordDir, host string) []string {
	if host == "" {
		return []string{recWorkOSRefresh}
	}
	recs := []string{recordName(recWorkOSRefresh, host)}
	claim, err := (&fileStore{dir: coordDir}).read(recLegacyHost)
	if errors.Is(err, ErrNotFound) || (err == nil && string(claim) == host) {
		recs = append(recs, recWorkOSRefresh)
	}
	return recs
}
