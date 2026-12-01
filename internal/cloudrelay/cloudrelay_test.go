package cloudrelay

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

var testMAC = func() SenderMAC {
	m, err := GenerateSenderMAC(nil)
	if err != nil {
		panic(err)
	}
	return m
}()

func mustKey(t *testing.T) KeyPair {
	t.Helper()
	k, err := GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSealRoundTrip(t *testing.T) {
	k := mustKey(t)
	msg := []byte(`{"sessions":[{"id":"s1","project_root":"/home/me/secret-project"}]}`)
	frame, err := Seal(nil, k.PublicKey(), testMAC, msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(frame, []byte("secret-project")) || bytes.Contains(frame, []byte("sessions")) {
		t.Fatal("the frame carries plaintext")
	}
	id, err := FrameKeyID(frame)
	if err != nil || id != k.KeyID() {
		t.Fatalf("FrameKeyID = %q, %v; want %q", id, err, k.KeyID())
	}
	got, err := Open(k, testMAC, frame)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Batch, msg) {
		t.Fatalf("round trip = %q", got.Batch)
	}
	// Two seals of the same plaintext differ (ephemeral key + nonce).
	frame2, _ := Seal(nil, k.PublicKey(), testMAC, msg)
	if bytes.Equal(frame, frame2) {
		t.Fatal("sealing is deterministic")
	}
}

func TestOpenRefusesTamper(t *testing.T) {
	k := mustKey(t)
	frame, err := Seal(nil, k.PublicKey(), testMAC, []byte("hello relay"))
	if err != nil {
		t.Fatal(err)
	}
	for i := headerSize; i < len(frame); i += 7 {
		bad := append([]byte(nil), frame...)
		bad[i] ^= 0x01
		if _, err := Open(k, testMAC, bad); !errors.Is(err, ErrOpenFailed) {
			t.Fatalf("flip at %d: err = %v, want ErrOpenFailed", i, err)
		}
	}
	// Truncation.
	if _, err := Open(k, testMAC, frame[:len(frame)-1]); !errors.Is(err, ErrOpenFailed) {
		t.Fatalf("truncated: %v", err)
	}
	// A header naming another key is refused before decryption.
	bad := append([]byte(nil), frame...)
	bad[5] ^= 0xff
	if _, err := Open(k, testMAC, bad); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("header tamper: %v", err)
	}
	// Magic.
	bad = append([]byte(nil), frame...)
	bad[0] = 'X'
	if _, err := Open(k, testMAC, bad); !errors.Is(err, ErrNotSealed) {
		t.Fatalf("magic tamper: %v", err)
	}
}

func TestOpenRefusesWrongKey(t *testing.T) {
	k, other := mustKey(t), mustKey(t)
	frame, _ := Seal(nil, k.PublicKey(), testMAC, []byte("for k only"))
	if _, err := Open(other, testMAC, frame); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("other key: %v", err)
	}
	// A frame re-headed for `other` (an attacker who rewrites the key id)
	// still cannot be opened by it: the AEAD binds the header and the
	// ciphertext was made for k.
	reheaded := append(frameHeader(other.KeyID()), frame[headerSize:]...)
	if _, err := Open(other, testMAC, reheaded); !errors.Is(err, ErrOpenFailed) {
		t.Fatalf("re-headed: %v", err)
	}
}

func TestKeysRoundTripAndGrammar(t *testing.T) {
	k := mustKey(t)
	back, err := ParsePrivate(k.MarshalPrivate())
	if err != nil || back.PublicKey() != k.PublicKey() || back.KeyID() != k.KeyID() {
		t.Fatalf("private round trip: %v", err)
	}
	if !ValidKeyID(k.KeyID()) {
		t.Fatalf("bad key id %q", k.KeyID())
	}
	if id, err := KeyIDOfPublic(k.PublicKey()); err != nil || id != k.KeyID() {
		t.Fatalf("KeyIDOfPublic: %q %v", id, err)
	}
	for _, bad := range []string{"", "sborpk1_", "sborpk1_AAAA", strings.Replace(k.PublicKey(), PublicKeyPrefix, "x_", 1), k.MarshalPrivate()} {
		if _, _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("ParsePublicKey(%q) accepted", bad)
		}
	}
	if _, err := ParsePrivate(k.PublicKey()); err == nil {
		t.Error("ParsePrivate accepted a public key")
	}
	if _, err := Seal(nil, k.PublicKey(), testMAC, nil); !errors.Is(err, ErrEmptyBody) {
		t.Errorf("empty seal: %v", err)
	}
}

func TestFrameKeyIDRefusesPlaintext(t *testing.T) {
	for _, body := range [][]byte{
		[]byte(`{"sessions":[]}`),
		{0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0},
		[]byte("SBR2short"),
		nil,
	} {
		if _, err := FrameKeyID(body); !errors.Is(err, ErrNotSealed) {
			t.Errorf("FrameKeyID(%q) = %v, want ErrNotSealed", body, err)
		}
	}
}

func TestTokenGrammar(t *testing.T) {
	tok, err := NewToken(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseToken(tok); err != nil {
		t.Fatal(err)
	}
	if got, err := TokenFromAuthorization("Bearer " + tok); err != nil || got != tok {
		t.Fatalf("from header: %q %v", got, err)
	}
	for _, bad := range []string{"", "sborl_", "sbocs_" + tok[6:], "Basic " + tok} {
		if _, err := TokenFromAuthorization(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if HashToken(tok) == HashToken(tok+"x") || len(HashToken(tok)) != 64 {
		t.Fatal("hash")
	}
}

func TestPullGateTable(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	live := Consent{Version: ConsentVersion, AcceptedAt: now}
	full := PullState{Consent: live, KeyPresent: true, Registered: true, SignedIn: true}
	cases := []struct {
		name string
		mut  func(*PullState)
		want string
	}{
		{"zero state is off", func(s *PullState) { *s = PullState{} }, ReasonNotOptedIn},
		{"opted out", func(s *PullState) { s.Consent.RevokedAt = now.Add(time.Minute) }, ReasonOptedOut},
		{"re-accepted after revoke", func(s *PullState) { s.Consent.RevokedAt = now.Add(-time.Minute) }, ReasonOK},
		{"old text", func(s *PullState) { s.Consent.Version = "ccp-relay-consent-v0" }, ReasonConsentOutdated},
		{"no key", func(s *PullState) { s.KeyPresent = false }, ReasonNoKey},
		{"not registered", func(s *PullState) { s.Registered = false }, ReasonNotRegistered},
		{"registered elsewhere", func(s *PullState) { s.RegisteredElsewhere = true }, ReasonElsewhere},
		{"signed out", func(s *PullState) { s.SignedIn = false }, ReasonNotSignedIn},
		{"all set", func(*PullState) {}, ReasonOK},
	}
	for _, c := range cases {
		s := full
		c.mut(&s)
		ok, reason := PullAllowed(s)
		if reason != c.want || ok != (c.want == ReasonOK) {
			t.Errorf("%s: (%v, %q), want %q", c.name, ok, reason, c.want)
		}
	}
	if ConsentLive(Consent{}) || !ConsentLive(live) {
		t.Fatal("ConsentLive")
	}
}

// TestSenderMAC (lane CCP-INT finding D3): a frame sealed by someone who has
// the node's public key but not the cloud environment's sender MAC secret
// opens with the node's key but is refused (ErrSenderMAC); the tag rides
// inside the AEAD, so the relay can neither read nor strip it; Seal refuses
// without a secret; a version-1 frame ("SBR1") is not a sealed frame.
func TestSenderMAC(t *testing.T) {
	k := mustKey(t)
	forger, _ := GenerateSenderMAC(nil)
	frame, err := Seal(nil, k.PublicKey(), forger, []byte("forged batch"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(k, testMAC, frame); !errors.Is(err, ErrSenderMAC) {
		t.Fatalf("forged frame: %v, want ErrSenderMAC", err)
	}
	if got, err := Open(k, forger, frame); err != nil || string(got.Batch) != "forged batch" {
		t.Fatalf("the sealer's own secret: %q %v", got.Batch, err)
	}
	if _, err := Seal(nil, k.PublicKey(), SenderMAC{}, []byte("x")); !errors.Is(err, ErrBadSenderMAC) {
		t.Fatalf("seal without a secret: %v", err)
	}
	if _, err := Open(k, SenderMAC{}, frame); !errors.Is(err, ErrBadSenderMAC) {
		t.Fatalf("open without a secret: %v", err)
	}
	back, err := ParseSenderMAC(testMAC.String())
	if err != nil || back.String() != testMAC.String() {
		t.Fatalf("MAC round trip: %v", err)
	}
	for _, bad := range []string{"", SenderMACPrefix, SenderMACPrefix + "AAAA", k.PublicKey(), strings.Replace(testMAC.String(), SenderMACPrefix, "x_", 1)} {
		if _, err := ParseSenderMAC(bad); err == nil {
			t.Errorf("ParseSenderMAC(%q) accepted", bad)
		}
	}
	for _, old := range []string{"SBR1", "SBR2"} {
		if _, err := FrameKeyID(append([]byte(old), frame[4:]...)); !errors.Is(err, ErrNotSealed) {
			t.Fatalf("an older %s frame: %v", old, err)
		}
	}
}

// TestFrameIDAndSealingTime (review round 1, finding 6): every frame carries
// a fresh random id and its sealing time, both inside the sender MAC and the
// AEAD, so the node can refuse a replay or a stale frame.
func TestFrameIDAndSealingTime(t *testing.T) {
	k := mustKey(t)
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	f1, err := SealAt(nil, at, k.PublicKey(), testMAC, []byte("batch"))
	if err != nil {
		t.Fatal(err)
	}
	f2, _ := SealAt(nil, at, k.PublicKey(), testMAC, []byte("batch"))
	o1, err := Open(k, testMAC, f1)
	if err != nil {
		t.Fatal(err)
	}
	o2, _ := Open(k, testMAC, f2)
	if len(o1.FrameID) != 32 || o1.FrameID == o2.FrameID {
		t.Fatalf("frame ids %q %q, want two distinct 16-byte ids", o1.FrameID, o2.FrameID)
	}
	if !o1.SealedAt.Equal(at) {
		t.Fatalf("sealed at %v, want %v", o1.SealedAt, at)
	}
	// The same frame opened twice names the same id: what the node's replay
	// record keys on.
	if again, _ := Open(k, testMAC, f1); again.FrameID != o1.FrameID {
		t.Fatal("one frame opened to two ids")
	}
}

// TestDrainExceedsPutRate (finding D2): at the default cadence one node drains
// more frames a minute than the relay accepts for its inbox, so a busy
// account cannot fill the inbox faster than its node empties it.
func TestDrainExceedsPutRate(t *testing.T) {
	if DrainPerMinute() <= float64(PutsPerMinute) {
		t.Fatalf("drain %.0f frames/min <= put rate %d/min", DrainPerMinute(), PutsPerMinute)
	}
}
