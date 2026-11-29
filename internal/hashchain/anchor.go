package hashchain

import (
	"crypto/ed25519"
	"errors"
	"time"
)

// Anchor is a signed checkpoint of one chain position: the organization, the
// seq, that row's hash and when it was signed. A verifier that trusts the
// signing key can start a walk at Position{Seq, RowHash} without the rows
// before it, which is what lets retention delete a prefix that ends at an
// anchor.
type Anchor struct {
	Org       string
	Seq       int64
	RowHash   []byte
	SignedAt  time.Time
	Signature []byte
	// PublicKey is the key the anchor was signed with, as recorded beside
	// it. A verifier that has its own copy of the organization's key checks
	// against that copy instead (VerifyAnchor's pub argument).
	PublicKey ed25519.PublicKey
}

// Position returns the chain position the anchor vouches for.
func (a Anchor) Position() Position { return Position{Seq: a.Seq, Hash: a.RowHash} }

// AnchorMessage is the byte string an anchor's signature covers: the anchor
// domain, then the organization, seq, row hash and signing time as encoded
// fields.
func AnchorMessage(domain, org string, seq int64, rowHash []byte, signedAt time.Time) []byte {
	return NewEncoder(domain).
		Str("org_id", org).
		Int("seq", seq).
		Str("row_hash", string(rowHash)).
		Unix("signed_at", signedAt).
		Bytes()
}

// ErrBadKey refuses a signing key that is not an Ed25519 private key.
var ErrBadKey = errors.New("hashchain: the anchor key is not an Ed25519 private key")

// SignAnchor signs org's position (seq, rowHash) at signedAt (truncated to
// the second, the unit the message carries) under domain.
func SignAnchor(domain string, key ed25519.PrivateKey, org string, seq int64, rowHash []byte, signedAt time.Time) (Anchor, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Anchor{}, ErrBadKey
	}
	at := signedAt.UTC().Truncate(time.Second)
	sig := ed25519.Sign(key, AnchorMessage(domain, org, seq, rowHash, at))
	pub, _ := key.Public().(ed25519.PublicKey)
	return Anchor{
		Org: org, Seq: seq, RowHash: append([]byte(nil), rowHash...), SignedAt: at,
		Signature: sig, PublicKey: append(ed25519.PublicKey(nil), pub...),
	}, nil
}

// VerifyAnchor reports whether a's signature verifies under pub. A pub of
// the wrong size is false.
func VerifyAnchor(domain string, a Anchor, pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, AnchorMessage(domain, a.Org, a.Seq, a.RowHash, a.SignedAt), a.Signature)
}

// VerifyAnchorAny reports whether a's signature verifies under any key of
// keys: a set of trusted keys spans a rotation of the signing key, so an
// anchor signed before the rotation verifies against the rotated-out key
// (review W1R-6). An empty set is false.
func VerifyAnchorAny(domain string, a Anchor, keys []ed25519.PublicKey) bool {
	for _, k := range keys {
		if VerifyAnchor(domain, a, k) {
			return true
		}
	}
	return false
}
