package signerd

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// TestDocErrorCodeTable pins the wire code per signer error (v1.48.0
// review, item 5). RefusedError unwraps to its cause, so a refusal whose
// cause wraps another error of the table must still answer "refused".
func TestDocErrorCodeTable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"refusal", refused(errors.New("availability body: bad")), ErrRefusedCode},
		{"wrapped refusal", fmt.Errorf("signerd.SignDocument: %w", refused(errors.New("bad"))), ErrRefusedCode},
		{"refusal of a version error", refused(fmt.Errorf("scope: %w", platformcontract.ErrVersionNotNewer)), ErrRefusedCode},
		{"refusal of a no-key error", refused(ErrNoKey), ErrRefusedCode},
		{"version_not_newer", fmt.Errorf("x: %w", platformcontract.ErrVersionNotNewer), ErrVersionNotNewerCode},
		{"no key", fmt.Errorf("signerd.SignDocument: %w", ErrNoKey), ErrNoKeyCode},
		{"anything else", errors.New("disk full"), ErrInternalCode},
	}
	for _, tc := range cases {
		if got := docErrorCode(tc.err); got != tc.want {
			t.Errorf("%s: docErrorCode = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestRefusedErrorUnwrapsToItsCause: errors.Is and errors.As reach the
// decode or Validate error behind a refusal, while Error and the wire
// reason stay the safe reason (the cause may name document content).
func TestRefusedErrorUnwrapsToItsCause(t *testing.T) {
	t.Parallel()
	var target struct{ A int }
	cause := json.Unmarshal([]byte(`{"A":"secret-value"}`), &target)
	err := fmt.Errorf("signerd.SignDocument: %w", refused(cause))
	var ute *json.UnmarshalTypeError
	if !errors.As(err, &ute) || !errors.Is(err, ErrDocumentRefused) {
		t.Fatalf("refusal %v: errors.As to the cause %v, errors.Is refused %v", err, errors.As(err, &ute), errors.Is(err, ErrDocumentRefused))
	}
	if strings.Contains(err.Error(), "secret-value") {
		t.Errorf("Error carries the cause's content: %q", err.Error())
	}
	resp := docErrorResponse(err)
	if resp.Error != ErrRefusedCode || resp.Reason != "field A is not int" {
		t.Errorf("response = %+v, want refused with the reason", resp)
	}
	var client RefusedError
	if errors.Unwrap(&client) != nil {
		t.Errorf("a client-side refusal (no cause) unwraps to %v, want nil", errors.Unwrap(&client))
	}
}

// TestClientErrorCodeTable pins the fixed codes a DocumentClient failure
// maps to: the signer's own code when it answered one, else no_answer.
// Never the error's text.
func TestClientErrorCodeTable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"refused", fmt.Errorf("signerd.DocumentClient: %w", &RefusedError{Reason: "x"}), ErrRefusedCode},
		{"version_not_newer", docClientError(ErrVersionNotNewerCode), ErrVersionNotNewerCode},
		{"no key", docClientError(ErrNoKeyCode), ErrNoKeyCode},
		{"peer refused", docClientError(ErrPeerRefusedCode), ErrPeerRefusedCode},
		{"internal", docClientError(ErrInternalCode), ErrInternalCode},
		{"a newer signer's code", docClientError("quota_exceeded"), "quota_exceeded"},
		{"an unsafe code", docClientError("Bad Code\n<x>"), "adodex"},
		{"nothing safe left", docClientError("!!"), "unrecognized"},
		{"no answer", errors.New("dial unix /run/sbo/signer.sock: connection refused"), NoAnswerCode},
	}
	for _, tc := range cases {
		if got := ClientErrorCode(tc.err); got != tc.want {
			t.Errorf("%s: ClientErrorCode = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := docClientError(ErrInternalCode).Error(); got != "signerd.DocumentClient: signer answered internal" {
		t.Errorf("an internal answer reads %q", got)
	}
}
