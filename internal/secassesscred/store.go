package secassesscred

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// KeystoreService is the OS keychain service of the credentials saved for LLM
// red team targets. It is a row of internal/keystore's service table.
const KeystoreService = "sbo-secassess-target-v1"

// recordPrefix starts the keychain record name of a slot.
const recordPrefix = "target."

// recordVersion is the layout version of a record.
const recordVersion = 1

// ErrInvalid is returned by Save for a credential that fails the shape rules
// (secassess.LLMRTCredentialProblem), a slot that is not one, or an origin that
// is missing. The error text is a closed phrase and never carries a value.
var ErrInvalid = errors.New("secassesscred: the credential is not valid")

// record is the stored form of a credential. Its String and format verbs never
// print: it is never handed to a logger, and the secret field has no json
// encoder besides the one in this file.
type record struct {
	V      int    `json:"v"`
	Kind   string `json:"kind"`
	Origin string `json:"origin"`
	Header string `json:"header,omitempty"`
	User   string `json:"user,omitempty"`
	Secret string `json:"secret"`
}

// Store reads and writes the credentials of the red team's targets. The zero
// value is not usable; use New or NewWith.
type Store struct {
	mu   sync.Mutex
	open func() keystore.Store
	s    keystore.Store
}

// New returns a Store that opens the keychain service lazily, with the owner-only
// file fallback under dir when the OS keychain is unavailable. A nil logger is
// tolerated.
func New(dir string, logger *slog.Logger) *Store {
	return &Store{open: func() keystore.Store { return keystore.Open(KeystoreService, dir, logger) }}
}

// NewWith returns a Store over an already-opened keystore (tests).
func NewWith(s keystore.Store) *Store { return &Store{s: s} }

// store opens the keystore on first use.
func (c *Store) store() keystore.Store {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.s == nil && c.open != nil {
		c.s = c.open()
	}
	return c.s
}

// name is the record name of a slot, or "" for a string that is not a slot of
// the form secassess.LLMRTCredentialSlot makes (so a caller can never reach
// another record of the service).
func name(slot string) string {
	if len(slot) != 33 || slot[0] != 'c' {
		return ""
	}
	for i := 1; i < len(slot); i++ {
		if c := slot[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return recordPrefix + slot
}

// Save stores cred under slot, replacing any credential saved there. The
// credential must pass the shape rules and carry the origin it is saved for.
func (c *Store) Save(slot string, cred secassess.LLMRTCredential) error {
	n := name(slot)
	if n == "" || cred.Origin == "" {
		return fmt.Errorf("secassesscred.Save: %w", ErrInvalid)
	}
	if code, _ := secassess.LLMRTCredentialProblem(cred); code != "" {
		return fmt.Errorf("secassesscred.Save: %w", ErrInvalid)
	}
	ks := c.store()
	if ks == nil {
		return errors.New("secassesscred.Save: no credential store")
	}
	b, err := json.Marshal(record{V: recordVersion, Kind: cred.Kind, Origin: cred.Origin, Header: cred.Header, User: cred.User, Secret: cred.Secret}) //nolint:gosec // G117: the record goes only to the keychain or the 0600 file store, never to a response or a log.
	if err != nil {
		return fmt.Errorf("secassesscred.Save: %w", ErrInvalid)
	}
	if err := ks.Set(n, string(b)); err != nil {
		return fmt.Errorf("secassesscred.Save: %w", err)
	}
	return nil
}

// Get returns the credential saved under slot. It returns false when none is
// saved, the record cannot be read or it is not a record this version wrote.
func (c *Store) Get(slot string) (secassess.LLMRTCredential, bool) {
	n := name(slot)
	if n == "" {
		return secassess.LLMRTCredential{}, false
	}
	ks := c.store()
	if ks == nil {
		return secassess.LLMRTCredential{}, false
	}
	raw, err := ks.Get(n)
	if err != nil {
		return secassess.LLMRTCredential{}, false
	}
	var r record
	if json.Unmarshal([]byte(raw), &r) != nil || r.V != recordVersion {
		return secassess.LLMRTCredential{}, false
	}
	return secassess.LLMRTCredential{Kind: r.Kind, Header: r.Header, User: r.User, Secret: r.Secret, Origin: r.Origin}, true
}

// Kind returns the kind word of the credential saved under slot ("bearer",
// "header" or "basic"), or "" when none is saved. It returns no value.
func (c *Store) Kind(slot string) string {
	cred, ok := c.Get(slot)
	if !ok {
		return ""
	}
	return cred.Kind
}

// Clear removes the credential saved under slot. Clearing a slot with nothing
// saved is not an error.
func (c *Store) Clear(slot string) error {
	n := name(slot)
	if n == "" {
		return fmt.Errorf("secassesscred.Clear: %w", ErrInvalid)
	}
	ks := c.store()
	if ks == nil {
		return errors.New("secassesscred.Clear: no credential store")
	}
	if err := ks.Delete(n); err != nil {
		return fmt.Errorf("secassesscred.Clear: %w", err)
	}
	return nil
}
