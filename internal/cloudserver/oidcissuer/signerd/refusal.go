package signerd

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// refusal.go: WHY the document signer refused (release v1.48.0 fix 1,
// decision L-452). Before it the signer answered "refused" and logged
// outcome=refused, so a body the signer's older build could not decode was
// indistinguishable from a bad request. The reason is the shape of the
// decode or Validate error: a field name, a fixed phrase from
// platformcontract, a JSON type. Never a value from the document, never a
// key: it is built from the error's structure where there is one, and every
// part is cut to a small safe alphabet and length.

// maxReason bounds a refusal reason, on the wire and in the log.
const maxReason = 200

// RefusedError is the document signer's refusal of a document or request,
// with its reason. errors.Is(err, ErrDocumentRefused) holds for it.
type RefusedError struct {
	// Reason says what was refused, in at most maxReason safe characters
	// (empty: a signer that predates refusal reasons).
	Reason string
	// cause is the error the refusal was built from (nil on the client,
	// which only receives the reason). It may name document content, so
	// it never reaches Error, the wire or a log: only errors.Is and
	// errors.As see it, through Unwrap.
	cause error
}

// Error implements error.
func (e *RefusedError) Error() string {
	if e.Reason == "" {
		return ErrDocumentRefused.Error()
	}
	return ErrDocumentRefused.Error() + ": " + e.Reason
}

// Is makes a RefusedError match ErrDocumentRefused.
func (e *RefusedError) Is(target error) bool { return target == ErrDocumentRefused }

// Unwrap returns the cause of the refusal (nil when there is none), so
// errors.Is and errors.As reach the decode or Validate error behind it.
// The wire code stays "refused" whatever the cause wraps: docErrorCode
// tests for a refusal first.
func (e *RefusedError) Unwrap() error { return e.cause }

// refused wraps the cause of a refusal as a RefusedError with its reason.
func refused(cause error) *RefusedError {
	return &RefusedError{Reason: RefusalReason(cause), cause: cause}
}

// RefusalReason is the cause of a refusal in safe words: the structure of a
// platformcontract.ValidationError or a JSON decode error where there is
// one, else the error's text cut to the safe alphabet. At most maxReason
// characters.
func RefusalReason(cause error) string {
	if cause == nil {
		return ""
	}
	prefix := ""
	if msg := cause.Error(); strings.HasPrefix(msg, "availability body") {
		prefix = "availability body: "
	}
	var ve *platformcontract.ValidationError
	var ute *json.UnmarshalTypeError
	var se *json.SyntaxError
	switch {
	case errors.As(cause, &ve):
		return cutReason(prefix + "invalid " + safeToken(ve.Field, 96) + ": " + safePhrase(ve.Reason, 80))
	case errors.As(cause, &ute):
		return cutReason(prefix + "field " + safeToken(ute.Field, 96) + " is not " + safeToken(ute.Type.String(), 32))
	case errors.As(cause, &se):
		return cutReason(prefix + "not JSON (offset " + strconv.FormatInt(se.Offset, 10) + ")")
	}
	msg := cause.Error()
	// encoding/json's unknown-field error has no type: `json: unknown field "x"`.
	if i := strings.Index(msg, `json: unknown field "`); i >= 0 {
		name := msg[i+len(`json: unknown field "`):]
		if j := strings.IndexByte(name, '"'); j >= 0 {
			name = name[:j]
		}
		return cutReason(prefix + "unknown field " + safeToken(name, 96))
	}
	return cutReason(safePhrase(msg, maxReason))
}

// CleanReason is a reason received over the wire made safe again: the safe
// phrase alphabet, at most maxReason characters.
func CleanReason(s string) string { return cutReason(safePhrase(s, maxReason)) }

func cutReason(s string) string {
	if len(s) > maxReason {
		s = s[:maxReason]
	}
	return strings.TrimSpace(s)
}

// safePhrase keeps letters, digits, spaces and the punctuation
// ._:+-,()"'/= of s (other runes dropped, runs of spaces folded), at most n.
func safePhrase(s string, n int) string {
	var sb strings.Builder
	space := false
	for _, r := range s {
		if sb.Len() >= n {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			strings.ContainsRune(`._:+-,()"'/=`, r):
			sb.WriteRune(r)
			space = false
		case r == ' ' || r == '\t':
			if !space && sb.Len() > 0 {
				sb.WriteByte(' ')
			}
			space = true
		}
	}
	return sb.String()
}
