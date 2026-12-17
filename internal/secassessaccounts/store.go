package secassessaccounts

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"

	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// KeystoreService is the OS keychain service of the API access test's accounts.
// It is a row of internal/keystore's service table.
const KeystoreService = "sbo-secassess-api-v1"

// recordVersion is the layout version of a record.
const recordVersion = 1

// The kinds of an account's credential.
const (
	// KindBearer is a token sent as "Authorization: Bearer <token>".
	KindBearer = "bearer"
	// KindHeader is a key sent in a header the person names (X-Api-Key and the
	// like).
	KindHeader = "header"
)

// MaxToken is the longest token or key held, in bytes.
const MaxToken = 4096

// ErrInvalid is returned by Save for an account that fails the shape rules. The
// error text is a closed phrase and never carries a value.
var ErrInvalid = errors.New("secassessaccounts: the account is not valid")

var (
	labelRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,40}$`)
	projectRe = regexp.MustCompile(`^[0-9a-f]{8,64}$`)
	slotNames = map[string]bool{"a": true, "b": true, "admin": true}
	// headerBarred are headers the person cannot name as the carrier of a key: the
	// ones that frame the request.
	headerBarred = map[string]bool{
		"host": true, "content-length": true, "transfer-encoding": true, "connection": true, "content-type": true,
		"accept": true, "user-agent": true, "cookie": true, "upgrade": true, "te": true, "trailer": true,
	}
)

// Account is what an account is, without its token.
type Account struct {
	Label string `json:"label"`
	Kind  string `json:"kind"`
	// Header is the header name the credential travels in ("Authorization" for a
	// bearer token).
	Header string `json:"header"`
}

// Credential is an account with its token, for the one caller that sends a
// request with it. Its String never prints the token.
type Credential struct {
	Account
	token string
}

// Value returns the header value to send: "Bearer <token>" or the key.
func (c Credential) Value() string {
	if c.Kind == KindBearer {
		return "Bearer " + c.token
	}
	return c.token
}

// Token returns the token alone (so a sender can hide it wherever it turns up in
// an answer).
func (c Credential) Token() string { return c.token }

// String never prints the token.
func (c Credential) String() string { return "credential(" + c.Label + ")" }

// GoString never prints the token.
func (c Credential) GoString() string { return c.String() }

// record is the stored form of an account.
type record struct {
	V      int    `json:"v"`
	Label  string `json:"label"`
	Kind   string `json:"kind"`
	Header string `json:"header"`
	Secret string `json:"secret"`
}

// Store reads and writes the accounts. The zero value is not usable; use New or
// NewWith.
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

// Backend names where the tokens are kept: "keychain" for the OS keychain, "file"
// for the owner-only file store, anything else for neither (it opens the store
// the first time, as every other call does).
func (c *Store) Backend() string {
	ks := c.store()
	if ks == nil {
		return ""
	}
	return ks.Backend()
}

func (c *Store) store() keystore.Store {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.s == nil && c.open != nil {
		c.s = c.open()
	}
	return c.s
}

// name is the record name of a project's slot, or "" for text that is not one (so
// a caller can never reach another record of the service).
func name(project, slot string) string {
	if !projectRe.MatchString(project) || !slotNames[slot] {
		return ""
	}
	return "acct." + project + "." + slot
}

// Slots lists the slot names.
func Slots() []string { return []string{"a", "b", "admin"} }

// ValidSlot reports whether s is an account slot.
func ValidSlot(s string) bool { return slotNames[s] }

// Problem is the plain reason an account would be refused, or "". It never
// echoes the token.
func Problem(label, kind, header, token string) string {
	switch {
	case !labelRe.MatchString(label):
		return "Give the account a short label of letters, digits and . _ - (up to 40 characters)."
	case kind != KindBearer && kind != KindHeader:
		return "Choose bearer token or API key header."
	case token == "":
		return "Paste the token or key."
	case len(token) > MaxToken:
		return "The token or key is longer than the 4096 bytes accepted."
	}
	for i := 0; i < len(token); i++ {
		if c := token[i]; c < 0x21 || c > 0x7e {
			return "The token or key holds a space or a character a header cannot carry. Paste it again without spaces or line breaks."
		}
	}
	if kind == KindHeader {
		h := strings.ToLower(header)
		if !secassess.ValidHeaderName(header) || headerBarred[h] {
			return "Name the header the key goes in, such as X-Api-Key. Headers that frame the request cannot be used."
		}
	}
	return ""
}

// Save stores an account under project and slot, replacing any account saved
// there. The token is checked for shape and never echoed.
func (c *Store) Save(project, slot, label, kind, header, token string) error {
	n := name(project, slot)
	if n == "" || Problem(label, kind, header, token) != "" {
		return fmt.Errorf("secassessaccounts.Save: %w", ErrInvalid)
	}
	if kind == KindBearer {
		header = "Authorization"
	}
	ks := c.store()
	if ks == nil {
		return errors.New("secassessaccounts.Save: no credential store")
	}
	b, err := json.Marshal(record{V: recordVersion, Label: label, Kind: kind, Header: header, Secret: token}) //nolint:gosec // G117: the record goes only to the keychain or the 0600 file store, never to a response or a log.
	if err != nil {
		return fmt.Errorf("secassessaccounts.Save: %w", ErrInvalid)
	}
	if err := ks.Set(n, string(b)); err != nil {
		return fmt.Errorf("secassessaccounts.Save: %w", err)
	}
	return nil
}

// Get returns the account saved under project and slot with its token. It
// returns false when none is saved or the record is not one this version wrote.
func (c *Store) Get(project, slot string) (Credential, bool) {
	n := name(project, slot)
	if n == "" {
		return Credential{}, false
	}
	ks := c.store()
	if ks == nil {
		return Credential{}, false
	}
	raw, err := ks.Get(n)
	if err != nil {
		return Credential{}, false
	}
	var r record
	if json.Unmarshal([]byte(raw), &r) != nil || r.V != recordVersion || r.Secret == "" {
		return Credential{}, false
	}
	return Credential{Account: Account{Label: r.Label, Kind: r.Kind, Header: r.Header}, token: r.Secret}, true
}

// SameToken reports whether the accounts saved under two slots of a project hold
// the same token. It compares inside the store and says only yes or no: neither
// token leaves it. It is false when either account is not saved.
func (c *Store) SameToken(project, x, y string) bool {
	if x == y {
		return false
	}
	cx, okx := c.Get(project, x)
	cy, oky := c.Get(project, y)
	if !okx || !oky {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cx.token), []byte(cy.token)) == 1
}

// Describe returns the accounts saved for a project by slot: labels, kinds and
// header names, never a token.
func (c *Store) Describe(project string) map[string]Account {
	out := map[string]Account{}
	for _, slot := range Slots() {
		if cr, ok := c.Get(project, slot); ok {
			out[slot] = cr.Account
		}
	}
	return out
}

// Clear removes the account saved under project and slot. Clearing a slot with
// nothing saved is not an error.
func (c *Store) Clear(project, slot string) error {
	n := name(project, slot)
	if n == "" {
		return fmt.Errorf("secassessaccounts.Clear: %w", ErrInvalid)
	}
	ks := c.store()
	if ks == nil {
		return errors.New("secassessaccounts.Clear: no credential store")
	}
	if err := ks.Delete(n); err != nil {
		return fmt.Errorf("secassessaccounts.Clear: %w", err)
	}
	return nil
}
