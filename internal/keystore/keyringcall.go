package keystore

import (
	"sync"

	keyring "github.com/zalando/go-keyring"
)

// keyringcall.go is the one place this package calls the keyring. The OS
// keychains (macOS Keychain, Windows Credential Manager, the Secret Service)
// take concurrent calls. The in-memory keyring a test binary and an
// EnvTestKeystore-started binary run on (go-keyring's MockInit) is a bare
// map with no lock, while the product calls the keyring from several
// goroutines at once: a cloud credential renewal writes the API token under
// the cross-process lock (WithLock) while a request reads it outside it.
// That was a data race in the store this package hands out, not in its
// callers (the v1.48.0 r2 gate, L-459: cloudclient
// TestHealUsesAnotherProcessesRenewal). So every call is serialized while
// the in-memory keyring is active; on the OS keychain nothing changes.

// memKeyringMu serializes keyring calls while osKeyringActive is false.
var memKeyringMu sync.Mutex

// lockMemKeyring takes memKeyringMu when the in-memory keyring is active
// and returns its unlock (a no-op on the OS keychain).
func lockMemKeyring() func() {
	if osKeyringActive {
		return func() {}
	}
	memKeyringMu.Lock()
	return memKeyringMu.Unlock
}

func krSet(service, user, value string) error {
	defer lockMemKeyring()()
	return keyring.Set(service, user, value)
}

func krGet(service, user string) (string, error) {
	defer lockMemKeyring()()
	return keyring.Get(service, user)
}

func krDelete(service, user string) error {
	defer lockMemKeyring()()
	return keyring.Delete(service, user)
}

func krDeleteAll(service string) error {
	defer lockMemKeyring()()
	return keyring.DeleteAll(service)
}
