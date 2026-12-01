package cloudrelay

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sealbox"
)

// The sealed frame (version 3: lane CCP-INT finding D3, review round 1
// finding 6):
//
//	magic "SBR3" (4) || key id (8 raw bytes) || ephemeral public (32) || nonce (12) || AES-GCM ciphertext+tag
//
// The last three parts are internal/sealbox's scheme V1 blob, raw (not
// base64). The additional data bound into the AEAD is aadDomain || the 12-byte
// header, so a frame whose header was altered (another key id, another magic)
// fails to open even when the body is intact.
//
// The sealed plaintext is the sender MAC tag (32 bytes), the frame id (16
// random bytes), the sealing time (8 bytes, big-endian Unix seconds) and the
// batch:
//
//	tag = HMAC-SHA256(sender MAC secret, macDomain || header || frame id || sealed at || batch)
//
// The frame id and the sealing time are bound into the tag, inside the AEAD,
// so the relay can neither change nor see them. The node keeps a bounded
// record of the ids it handled and refuses a frame it has seen (a replay:
// the relay, or anyone holding a put token, putting the same frame again)
// or one sealed too long ago or too far ahead (cloudrelay.MaxFrameAge,
// MaxFrameSkew).
//
// The relay public key is not a secret (it sits in the cloud environment's
// settings), so anyone who learns it could seal a frame the node would open.
// The sender MAC secret is known only to the node and the cloud environment
// (SBO_CLOUD_SESSION_RELAY_MAC), never sent to the relay, and the tag rides
// INSIDE the AEAD, so the relay can neither read nor strip it: a frame without
// a valid tag is refused by the node before anything lands (ErrSenderMAC).
// Earlier versions ("SBR1" with no tag, "SBR2" with no frame id) are refused
// at the relay as not sealed.
const (
	frameMagic    = "SBR3"
	keyIDBytes    = 8
	headerSize    = len(frameMagic) + keyIDBytes
	ephSize       = 32
	nonceSize     = 12
	tagSize       = 16
	macTagSize    = sha256.Size
	frameIDBytes  = 16
	sealedAtBytes = 8
	metaSize      = frameIDBytes + sealedAtBytes
	minFrameSize  = headerSize + ephSize + nonceSize + tagSize + macTagSize + metaSize + 1
	aadDomain     = "sbo-cloud-relay-seal-v3\x00"
	macDomain     = "sbo-cloud-relay-sender-mac-v2\x00"
)

// Opened is a frame the node opened and whose sender MAC verified.
type Opened struct {
	// Batch is the sealed plaintext (the gzipped cloud-session batch).
	Batch []byte
	// FrameID is the frame's random id (32 lower-case hex characters),
	// authenticated by the sender MAC: the node's replay record keys on it.
	FrameID string
	// SealedAt is when the cloud environment sealed the frame (its clock,
	// whole seconds), authenticated by the sender MAC.
	SealedAt time.Time
}

// SenderMACPrefix marks a sender MAC secret in its text form, the value the
// VM's SBO_CLOUD_SESSION_RELAY_MAC carries.
const SenderMACPrefix = "sbormac1_"

// senderMACBytes is the secret's length.
const senderMACBytes = 32

// PublicKeyPrefix marks a relay public key in its text form, the value the
// VM's SBO_CLOUD_SESSION_RELAY_KEY carries.
const PublicKeyPrefix = "sborpk1_"

// privateKeyPrefix marks the node's private key in its stored text form.
const privateKeyPrefix = "sborsk1_"

// Errors. Open never says WHY authentication failed (wrong key, a tampered
// frame and a changed header are all ErrOpenFailed), so it is no oracle.
var (
	ErrBadPublicKey  = errors.New("cloudrelay: not a relay public key (want sborpk1_ + 43 base64url characters)")
	ErrBadPrivateKey = errors.New("cloudrelay: not a relay private key")
	ErrNotSealed     = errors.New("cloudrelay: body is not a sealed relay frame")
	ErrKeyMismatch   = errors.New("cloudrelay: the frame is sealed to another relay key")
	ErrOpenFailed    = errors.New("cloudrelay: open failed (wrong key or tampered frame)")
	ErrEmptyBody     = errors.New("cloudrelay: nothing to seal")
	ErrBadSenderMAC  = errors.New("cloudrelay: not a sender MAC secret (want sbormac1_ + 43 base64url characters)")
	// ErrSenderMAC: the frame opened with the node's key but its sender MAC
	// tag is missing or wrong, so whoever sealed it does not hold the
	// cloud environment's SBO_CLOUD_SESSION_RELAY_MAC.
	ErrSenderMAC = errors.New("cloudrelay: the frame's sender MAC does not verify")
)

// SenderMAC is the sender MAC secret the node generates at enable and the
// cloud environment holds (SBO_CLOUD_SESSION_RELAY_MAC). It never reaches the
// relay.
type SenderMAC struct {
	key []byte
}

// GenerateSenderMAC makes a fresh 32-byte secret. rng nil means crypto/rand.
func GenerateSenderMAC(rng io.Reader) (SenderMAC, error) {
	if rng == nil {
		rng = rand.Reader
	}
	b := make([]byte, senderMACBytes)
	if _, err := io.ReadFull(rng, b); err != nil {
		return SenderMAC{}, fmt.Errorf("cloudrelay.GenerateSenderMAC: %w", err)
	}
	return SenderMAC{key: b}, nil
}

// ParseSenderMAC reads the text form.
func ParseSenderMAC(s string) (SenderMAC, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, SenderMACPrefix) {
		return SenderMAC{}, ErrBadSenderMAC
	}
	raw, err := base64.RawURLEncoding.DecodeString(s[len(SenderMACPrefix):])
	if err != nil || len(raw) != senderMACBytes {
		return SenderMAC{}, ErrBadSenderMAC
	}
	return SenderMAC{key: raw}, nil
}

// Valid reports whether the secret is set.
func (m SenderMAC) Valid() bool { return len(m.key) == senderMACBytes }

// String returns the text form (sbormac1_ + base64url), "" when unset. It is
// the secret: shown once on the dashboard and the enable output, kept in the
// node's keystore, never logged.
func (m SenderMAC) String() string {
	if !m.Valid() {
		return ""
	}
	return SenderMACPrefix + base64.RawURLEncoding.EncodeToString(m.key)
}

func (m SenderMAC) tag(header, meta, batch []byte) []byte {
	h := hmac.New(sha256.New, m.key)
	h.Write([]byte(macDomain))
	h.Write(header)
	h.Write(meta)
	h.Write(batch)
	return h.Sum(nil)
}

// KeyPair is the node's relay key pair. The private half never leaves the
// node; the public half is what the cloud environment's settings carry.
type KeyPair struct {
	priv *ecdh.PrivateKey
}

// GenerateKey makes a fresh X25519 key pair on the node. rng nil means
// crypto/rand.
func GenerateKey(rng io.Reader) (KeyPair, error) {
	if rng == nil {
		rng = rand.Reader
	}
	priv, err := ecdh.X25519().GenerateKey(rng)
	if err != nil {
		return KeyPair{}, fmt.Errorf("cloudrelay.GenerateKey: %w", err)
	}
	return KeyPair{priv: priv}, nil
}

// Valid reports whether the pair holds a key.
func (k KeyPair) Valid() bool { return k.priv != nil }

// PublicKey returns the text form of the public half (sborpk1_ + base64url).
func (k KeyPair) PublicKey() string {
	if k.priv == nil {
		return ""
	}
	return PublicKeyPrefix + base64.RawURLEncoding.EncodeToString(k.priv.PublicKey().Bytes())
}

// KeyID returns the public key's id (16 lower-case hex characters).
func (k KeyPair) KeyID() string {
	if k.priv == nil {
		return ""
	}
	return keyIDOf(k.priv.PublicKey().Bytes())
}

// MarshalPrivate returns the private key's stored text form. The caller keeps
// it in an owner-only file; it is never sent anywhere.
func (k KeyPair) MarshalPrivate() string {
	if k.priv == nil {
		return ""
	}
	return privateKeyPrefix + base64.RawURLEncoding.EncodeToString(k.priv.Bytes())
}

// ParsePrivate reverses MarshalPrivate.
func ParsePrivate(s string) (KeyPair, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, privateKeyPrefix) {
		return KeyPair{}, ErrBadPrivateKey
	}
	raw, err := base64.RawURLEncoding.DecodeString(s[len(privateKeyPrefix):])
	if err != nil || len(raw) != 32 {
		return KeyPair{}, ErrBadPrivateKey
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return KeyPair{}, ErrBadPrivateKey
	}
	return KeyPair{priv: priv}, nil
}

// ParsePublicKey decodes a text public key into its raw 32 bytes and key id.
func ParsePublicKey(s string) (raw []byte, keyID string, err error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, PublicKeyPrefix) {
		return nil, "", ErrBadPublicKey
	}
	raw, err = base64.RawURLEncoding.DecodeString(s[len(PublicKeyPrefix):])
	if err != nil || len(raw) != 32 {
		return nil, "", ErrBadPublicKey
	}
	if _, err := ecdh.X25519().NewPublicKey(raw); err != nil {
		return nil, "", ErrBadPublicKey
	}
	return raw, keyIDOf(raw), nil
}

// KeyIDOfPublic returns the key id of a text public key.
func KeyIDOfPublic(s string) (string, error) {
	_, id, err := ParsePublicKey(s)
	return id, err
}

// ValidKeyID reports whether id has the key id shape.
func ValidKeyID(id string) bool {
	if len(id) != 2*keyIDBytes || strings.ToLower(id) != id {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func keyIDOf(raw []byte) string {
	sum := sha256.Sum256(append([]byte("sbo-cloud-relay-key-id-v1\x00"), raw...))
	return hex.EncodeToString(sum[:keyIDBytes])
}

// Seal seals plaintext (the cloud-session batch) to the text public key, with
// a fresh frame id, the current time and the sender MAC tag inside the AEAD,
// and returns the frame the relay stores. rng nil means crypto/rand. Seal
// runs in the cloud VM; it needs the public key and the sender MAC secret,
// and refuses without either.
func Seal(rng io.Reader, publicKey string, mac SenderMAC, plaintext []byte) ([]byte, error) {
	return SealAt(rng, time.Now(), publicKey, mac, plaintext)
}

// SealAt is Seal with the sealing time given (tests, and a shipper with its
// own clock).
func SealAt(rng io.Reader, now time.Time, publicKey string, mac SenderMAC, plaintext []byte) ([]byte, error) {
	if rng == nil {
		rng = rand.Reader
	}
	if len(plaintext) == 0 {
		return nil, ErrEmptyBody
	}
	if !mac.Valid() {
		return nil, ErrBadSenderMAC
	}
	raw, keyID, err := ParsePublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, ErrBadPublicKey
	}
	header := frameHeader(keyID)
	meta := make([]byte, metaSize)
	if _, err := io.ReadFull(rng, meta[:frameIDBytes]); err != nil {
		return nil, fmt.Errorf("cloudrelay.Seal: frame id: %w", err)
	}
	binary.BigEndian.PutUint64(meta[frameIDBytes:], uint64(now.Unix()))
	inner := make([]byte, 0, macTagSize+metaSize+len(plaintext))
	inner = append(inner, mac.tag(header, meta, plaintext)...)
	inner = append(inner, meta...)
	inner = append(inner, plaintext...)
	blobB64, err := sealbox.Seal(rng, pub, inner, aadFor(header))
	if err != nil {
		return nil, fmt.Errorf("cloudrelay.Seal: %w", err)
	}
	blob, err := base64.StdEncoding.DecodeString(blobB64)
	if err != nil {
		return nil, fmt.Errorf("cloudrelay.Seal: %w", err)
	}
	out := make([]byte, 0, len(header)+len(blob))
	out = append(out, header...)
	return append(out, blob...), nil
}

// Open opens a frame with the node's key pair and checks its sender MAC tag
// with the node's sender MAC secret. A frame sealed to another key is
// ErrKeyMismatch (the header names the key, which is not secret); every AEAD
// failure is ErrOpenFailed; a frame that opens but whose tag does not verify
// is ErrSenderMAC (sealed by someone who has the public key but not the
// cloud environment's secret). The frame id and sealing time it returns are
// covered by the tag; judging them (replay, age) is the caller's.
func Open(k KeyPair, mac SenderMAC, frame []byte) (Opened, error) {
	if k.priv == nil {
		return Opened{}, ErrBadPrivateKey
	}
	if !mac.Valid() {
		return Opened{}, ErrBadSenderMAC
	}
	keyID, err := FrameKeyID(frame)
	if err != nil {
		return Opened{}, err
	}
	if keyID != k.KeyID() {
		return Opened{}, ErrKeyMismatch
	}
	header := frame[:headerSize]
	inner, err := sealbox.Open(sealbox.KeyPair{Private: k.priv},
		base64.StdEncoding.EncodeToString(frame[headerSize:]), aadFor(header))
	if err != nil {
		return Opened{}, ErrOpenFailed
	}
	if len(inner) <= macTagSize+metaSize {
		return Opened{}, ErrSenderMAC
	}
	got, meta, batch := inner[:macTagSize], inner[macTagSize:macTagSize+metaSize], inner[macTagSize+metaSize:]
	if !hmac.Equal(got, mac.tag(header, meta, batch)) {
		return Opened{}, ErrSenderMAC
	}
	return Opened{
		Batch:    batch,
		FrameID:  hex.EncodeToString(meta[:frameIDBytes]),
		SealedAt: time.Unix(int64(binary.BigEndian.Uint64(meta[frameIDBytes:])), 0).UTC(),
	}, nil
}

// FrameKeyID checks a frame's shape (magic, minimum length) and returns the
// key id its header names. The relay calls it to refuse anything that is not a
// sealed frame, and to refuse a frame sealed to a key other than the inbox's;
// it cannot read the body.
func FrameKeyID(frame []byte) (string, error) {
	if len(frame) < minFrameSize || !bytes.HasPrefix(frame, []byte(frameMagic)) {
		return "", ErrNotSealed
	}
	return hex.EncodeToString(frame[len(frameMagic):headerSize]), nil
}

func frameHeader(keyID string) []byte {
	idRaw, _ := hex.DecodeString(keyID)
	h := make([]byte, 0, headerSize)
	h = append(h, frameMagic...)
	return append(h, idRaw...)
}

func aadFor(header []byte) []byte {
	return append([]byte(aadDomain), header...)
}
