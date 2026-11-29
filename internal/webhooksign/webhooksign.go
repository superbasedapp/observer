package webhooksign

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Header is the HTTP header that carries the signature.
const Header = "X-SBO-Signature"

// Scheme is the signature scheme tag of an HMAC-SHA256 value in the header.
const Scheme = "v1"

// DefaultTolerance is how far a signed timestamp may sit from the
// receiver's clock, either way, before Verify refuses it.
const DefaultTolerance = 5 * time.Minute

// SecretPrefix starts every secret NewSecret mints, so a secret pasted into
// the wrong field is recognisable as one.
const SecretPrefix = "whsec_"

// secretBytes is the random length of a minted secret (256 bits).
const secretBytes = 32

// maxHeaderLen bounds the header Verify parses.
const maxHeaderLen = 4096

// The errors Verify returns; errors.Is matches them. None carries the
// secret, the body or a MAC.
var (
	// ErrNoSignature is a missing or empty header.
	ErrNoSignature = errors.New("webhooksign: no signature header")
	// ErrMalformed is a header that does not parse as t=<unix>,v1=<hex>.
	ErrMalformed = errors.New("webhooksign: malformed signature header")
	// ErrTimestamp is a timestamp outside the tolerance window.
	ErrTimestamp = errors.New("webhooksign: timestamp outside the tolerance window")
	// ErrMismatch is a well-formed header whose v1 values all differ from
	// the HMAC of the timestamp and body under the secret.
	ErrMismatch = errors.New("webhooksign: signature does not match")
	// ErrNoSecret is an empty secret: nothing is signed or verified with it.
	ErrNoSecret = errors.New("webhooksign: empty secret")
)

// NewSecret mints a fresh secret: SecretPrefix and 32 random bytes in
// unpadded base64url. rnd nil reads crypto/rand.
func NewSecret(rnd io.Reader) (string, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	b := make([]byte, secretBytes)
	if _, err := io.ReadFull(rnd, b); err != nil {
		return "", fmt.Errorf("webhooksign.NewSecret: %w", err)
	}
	return SecretPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// MAC is the lower-case hex HMAC-SHA256 of "<unix>.<body>" under secret
// (the secret's bytes as written, prefix included).
func MAC(secret []byte, unix int64, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(strconv.FormatInt(unix, 10)))
	m.Write([]byte{'.'})
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// Sign returns the header value for body sent at ts: "t=<unix>,v1=<hex>".
func Sign(secret []byte, ts time.Time, body []byte) (string, error) {
	if len(secret) == 0 {
		return "", ErrNoSecret
	}
	unix := ts.Unix()
	return "t=" + strconv.FormatInt(unix, 10) + "," + Scheme + "=" + MAC(secret, unix, body), nil
}

// Parsed is a parsed header: its timestamp and every v1 value it carries.
type Parsed struct {
	Unix int64
	V1   []string
}

// Parse reads a header value. Unknown keys are ignored (a later scheme may
// ride beside v1); a missing or repeated t, a non-numeric t, or no v1 is
// ErrMalformed.
func Parse(header string) (Parsed, error) {
	header = strings.TrimSpace(header)
	if header == "" {
		return Parsed{}, ErrNoSignature
	}
	if len(header) > maxHeaderLen {
		return Parsed{}, ErrMalformed
	}
	var p Parsed
	haveT := false
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return Parsed{}, ErrMalformed
		}
		switch k {
		case "t":
			if haveT {
				return Parsed{}, ErrMalformed
			}
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 {
				return Parsed{}, ErrMalformed
			}
			p.Unix, haveT = n, true
		case Scheme:
			if v == "" {
				return Parsed{}, ErrMalformed
			}
			p.V1 = append(p.V1, v)
		}
	}
	if !haveT || len(p.V1) == 0 {
		return Parsed{}, ErrMalformed
	}
	return p, nil
}

// Verify checks header against body under secret at now: the timestamp
// must sit within tolerance of now (tolerance <= 0 means DefaultTolerance)
// and one v1 value must equal the HMAC, compared in constant time.
func Verify(secret []byte, header string, body []byte, now time.Time, tolerance time.Duration) error {
	if len(secret) == 0 {
		return ErrNoSecret
	}
	p, err := Parse(header)
	if err != nil {
		return err
	}
	if tolerance <= 0 {
		tolerance = DefaultTolerance
	}
	skew := now.Sub(time.Unix(p.Unix, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew > tolerance {
		return ErrTimestamp
	}
	want := []byte(MAC(secret, p.Unix, body))
	ok := false
	for _, v := range p.V1 {
		if hmac.Equal(want, []byte(strings.ToLower(v))) {
			ok = true
		}
	}
	if !ok {
		return ErrMismatch
	}
	return nil
}
