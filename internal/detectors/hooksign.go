package detectors

import (
	"time"

	"github.com/marmutapp/superbased-observer/internal/webhooksign"
)

// hooksign.go signs a custom hook request (gap row N3) through wave 2's
// shared webhook signer, W2-BUDSCOPE's internal/webhooksign: the header
// value is "t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>",
// the same wire value this lane signed before the switch. The custom hook
// keeps its own header name (HookSignatureHeader); webhooksign.Header is the
// alert webhooks' header and does not bind this one.

// The custom hook signature headers.
const (
	// HookSignatureHeader carries "t=<unix seconds>,v1=<hex HMAC-SHA256>".
	HookSignatureHeader = "X-Superbased-Signature"
	// HookIDHeader names the detector the call is for.
	HookIDHeader = "X-Superbased-Detector"
	// HookSignatureMaxSkew is how far a receiver should accept the
	// timestamp from its own clock (VerifyHookSignature).
	HookSignatureMaxSkew = webhooksign.DefaultTolerance
	// MinHookSecretBytes is the shortest hook secret the store accepts.
	MinHookSecretBytes = 32
)

// hookSignature is the one signing function: webhooksign's signer.
var hookSignature = webhookSignature

// HookSignature returns the HookSignatureHeader value for body sent at ts
// with secret: HMAC-SHA256 over "<unix seconds>.<body>". It is "" for an
// empty secret (nothing is signed with one; detectorsnet refuses a hook
// secret shorter than MinHookSecretBytes before it signs).
func HookSignature(secret []byte, ts time.Time, body []byte) string {
	return hookSignature(secret, ts, body)
}

// webhookSignature adapts webhooksign.Sign to hookSignature's shape.
func webhookSignature(secret []byte, ts time.Time, body []byte) string {
	v, err := webhooksign.Sign(secret, ts, body)
	if err != nil {
		return ""
	}
	return v
}

// VerifyHookSignature checks a HookSignatureHeader value the way a receiver
// should: the timestamp within HookSignatureMaxSkew of now, and the MAC
// compared in constant time (webhooksign.Verify). The documentation's
// receiver example and the tests use it.
func VerifyHookSignature(secret []byte, header string, body []byte, now time.Time) bool {
	return webhooksign.Verify(secret, header, body, now, HookSignatureMaxSkew) == nil
}
