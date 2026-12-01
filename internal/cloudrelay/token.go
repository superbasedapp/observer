package cloudrelay

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// TokenPrefix marks a relay put token. The token can do exactly one thing:
// append a sealed frame to one inbox. It cannot read, list, ack or delete, so
// a leaked token lets its holder add junk to the owner's inbox (bounded by the
// caps), never read it.
const TokenPrefix = "sborl_"

const tokenBytes = 32

// TokenLifetime is how long a relay put token stays valid. The token lives in
// a cloud environment's network secret, so a short lifetime would break the
// owner's capture every few hours; the owner re-registers (Settings, "Rotate")
// to replace it, and opting out revokes it at once.
const TokenLifetime = 90 * 24 * time.Hour

// ErrBadToken is a value that is not a relay put token.
var ErrBadToken = errors.New("cloudrelay: not a relay token")

// NewToken mints a fresh relay put token. rng nil means crypto/rand.
func NewToken(rng io.Reader) (string, error) {
	if rng == nil {
		rng = rand.Reader
	}
	b := make([]byte, tokenBytes)
	if _, err := io.ReadFull(rng, b); err != nil {
		return "", fmt.Errorf("cloudrelay.NewToken: %w", err)
	}
	return TokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// ParseToken checks the grammar of a relay put token.
func ParseToken(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, TokenPrefix) {
		return "", ErrBadToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(s[len(TokenPrefix):])
	if err != nil || len(raw) != tokenBytes {
		return "", ErrBadToken
	}
	return s, nil
}

// TokenFromAuthorization reads a relay token from an Authorization header
// value ("Bearer sborl_...").
func TokenFromAuthorization(h string) (string, error) {
	const p = "bearer "
	h = strings.TrimSpace(h)
	if len(h) <= len(p) || !strings.EqualFold(h[:len(p)], p) {
		return "", ErrBadToken
	}
	return ParseToken(h[len(p):])
}

// HashToken is the stored form of a token (sha256 hex). The secret itself is
// shown once at registration and stored nowhere.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// LandingTokenID is the public ship-token id the node lands relay batches
// under (store.LandCloudSessionEnvelope's ownership tag and volume cap): a
// stable cst_ id derived from the relay key id, so every session a relay key
// created stays writable by that key's later batches, a session the node
// captured itself is never overwritten (ledger CLOUDSESS-8), and a key
// rotation starts a fresh volume count. It names no row in the node's ship
// token table; it is never a credential.
func LandingTokenID(keyID string) string {
	sum := sha256.Sum256([]byte("sbo-cloud-relay-landing-v1\x00" + keyID))
	return "cst_" + hex.EncodeToString(sum[:12])
}
