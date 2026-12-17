package checkconsent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/marmutapp/superbased-observer/internal/guardposture"
	"github.com/marmutapp/superbased-observer/internal/secliveness"
)

// Version is bumped when the accept text changes materially (a new
// request); a record of an older version reads not accepted.
const Version = 1

// FilePrefix starts each issuer's record name in the security directory:
// secret-check-consent-<issuer>.json. Each issuer has its own accept.
const FilePrefix = "secret-check-consent-"

// File is issuer's record name, or "" for an issuer no row covers.
func File(issuer string) string {
	if _, ok := secliveness.ByID(issuer); !ok {
		return ""
	}
	return FilePrefix + issuer + ".json"
}

// macDomain separates this record's MAC from every other use of the
// posture key.
const macDomain = "sbo-secret-check-consent-v1"

// Surfaces are the places that may record the accept: each is an explicit
// action by a person.
var Surfaces = map[string]bool{"dashboard": true, "cli": true}

// Text is what a person accepts for issuer, on both surfaces: what is sent
// and to whom ("" for an issuer no row covers).
func Text(issuer string) string {
	i, ok := secliveness.ByID(issuer)
	if !ok {
		return ""
	}
	return secliveness.AcceptText(i)
}

// Consent is the node's record of one issuer's accept.
type Consent struct {
	Version int `json:"version"`
	// Issuer is the issuer row the accept covers.
	Issuer     string    `json:"issuer"`
	AcceptedAt time.Time `json:"accepted_at"`
	// Surface is where it was accepted: "cli" or "dashboard".
	Surface string `json:"surface"`
	// By is the local account the accepting process ran as, when known.
	By string `json:"by,omitempty"`
	// MAC is the record's MAC under the posture key (canonical).
	MAC string `json:"mac,omitempty"`
	// Verified is set only by Read, when the MAC verified, and by Record;
	// it is never read from the file.
	Verified bool `json:"-"`
}

// canonical is the MAC input: every field but the MAC, in a fixed order.
func (c Consent) canonical() []byte {
	var b bytes.Buffer
	b.WriteString(strconv.Itoa(c.Version))
	b.WriteByte('\n')
	b.WriteString(strconv.Quote(c.Issuer))
	b.WriteByte('\n')
	b.WriteString(c.AcceptedAt.UTC().Format(time.RFC3339Nano))
	b.WriteByte('\n')
	b.WriteString(strconv.Quote(c.Surface))
	b.WriteByte('\n')
	b.WriteString(strconv.Quote(c.By))
	return b.Bytes()
}

// Accepted reports whether c is a verified record of the current text given
// on a surface that records consent.
func (c Consent) Accepted() bool {
	return c.Verified && c.Version >= Version && !c.AcceptedAt.IsZero() && Surfaces[c.Surface] && File(c.Issuer) != ""
}

// Read reads issuer's record in securityDir and verifies its MAC under key;
// anything missing, unreadable, unverified or naming another issuer reads
// not accepted.
func Read(securityDir, issuer string, key []byte) Consent {
	name := File(issuer)
	if securityDir == "" || name == "" {
		return Consent{}
	}
	f, err := os.Open(filepath.Join(securityDir, name))
	if err != nil {
		return Consent{}
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) == 0 || len(b) > 4096 {
		return Consent{}
	}
	var c Consent
	if json.Unmarshal(b, &c) != nil {
		return Consent{}
	}
	c.Verified = c.Issuer == issuer && len(key) > 0 && guardposture.VerifyRecordMAC(macDomain, c.canonical(), key, c.MAC)
	return c
}

// Record records issuer's accept given on surface by the account by at at,
// signed under key, atomically (0600, the directory 0700).
func Record(securityDir, issuer, surface, by string, at time.Time, key []byte) (Consent, error) {
	if securityDir == "" {
		return Consent{}, errors.New("checkconsent.Record: no security directory")
	}
	name := File(issuer)
	if name == "" {
		return Consent{}, errors.New("checkconsent.Record: unknown issuer")
	}
	if !Surfaces[surface] || at.IsZero() {
		return Consent{}, errors.New("checkconsent.Record: an accepting surface and a time are required")
	}
	if len(key) == 0 {
		return Consent{}, errors.New("checkconsent.Record: no signing key")
	}
	if len(by) > 128 {
		by = by[:128]
	}
	c := Consent{Version: Version, Issuer: issuer, AcceptedAt: at.UTC(), Surface: surface, By: by}
	c.MAC = guardposture.RecordMAC(macDomain, c.canonical(), key)
	b, err := json.Marshal(c)
	if err != nil {
		return Consent{}, fmt.Errorf("checkconsent.Record: %w", err)
	}
	if err := os.MkdirAll(securityDir, 0o700); err != nil {
		return Consent{}, fmt.Errorf("checkconsent.Record: %w", err)
	}
	tmp, err := os.CreateTemp(securityDir, ".tmp-secret-check-consent-*")
	if err != nil {
		return Consent{}, fmt.Errorf("checkconsent.Record: %w", err)
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmpName, 0o600)
	}
	if werr == nil {
		werr = os.Rename(tmpName, filepath.Join(securityDir, name))
	}
	if werr != nil {
		_ = os.Remove(tmpName)
		return Consent{}, fmt.Errorf("checkconsent.Record: %w", werr)
	}
	c.Verified = true
	return c, nil
}
