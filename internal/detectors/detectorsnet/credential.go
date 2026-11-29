package detectorsnet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/marmutapp/superbased-observer/internal/detectors"
)

// Credential is one detector's secret material, sealed at rest by the store
// (as the JSON MarshalCredential returns) and opened only here.
type Credential struct {
	// APIKey is an Azure resource key, an OpenAI key, or the optional bearer
	// key of a webhook or custom hook.
	APIKey string `json:"api_key,omitempty"`
	// AccessKeyID and SecretAccessKey are an AWS access key pair.
	AccessKeyID     string `json:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	// SessionToken is an optional AWS session token.
	SessionToken string `json:"session_token,omitempty"`
	// HookSecret is a custom hook's HMAC secret (at least
	// detectors.MinHookSecretBytes).
	HookSecret string `json:"hook_secret,omitempty"`
}

// ErrCredential wraps every credential refusal. Its messages name fields,
// never values.
var ErrCredential = errors.New("detectorsnet: invalid detector credential")

// Credential bounds.
const (
	// maxCredentialJSON bounds a sealed credential document.
	maxCredentialJSON = 16 << 10
	// maxCredentialField bounds one field (an AWS session token is the
	// longest, at a few kilobytes).
	maxCredentialField = 4096
)

// awsKeyIDRE is an AWS access key id (the shape cloudsign signs with).
var awsKeyIDRE = regexp.MustCompile(`^[A-Za-z0-9]{1,128}$`)

func credentialError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrCredential, fmt.Sprintf(format, args...))
}

// fields returns the credential's fields by json name, in a fixed order.
func (c Credential) fields() [][2]string {
	return [][2]string{
		{"api_key", c.APIKey},
		{"access_key_id", c.AccessKeyID},
		{"secret_access_key", c.SecretAccessKey},
		{"session_token", c.SessionToken},
		{"hook_secret", c.HookSecret},
	}
}

// values returns the non-empty field values (for scrubbing messages).
func (c Credential) values() []string {
	var out []string
	for _, f := range c.fields() {
		if f[1] != "" {
			out = append(out, f[1])
		}
	}
	return out
}

// check applies the shape rules every field shares: at least one field set;
// each set field one opaque token (no whitespace or control character) of at
// most maxCredentialField bytes; an AWS key id in its shape; a hook secret
// at least detectors.MinHookSecretBytes long.
func (c Credential) check() error {
	set := 0
	for _, f := range c.fields() {
		if f[1] == "" {
			continue
		}
		set++
		if len(f[1]) > maxCredentialField {
			return credentialError("%s is longer than %d bytes", f[0], maxCredentialField)
		}
		for _, r := range f[1] {
			if r <= 0x20 || r == 0x7f {
				return credentialError("%s must be one token with no spaces or control characters", f[0])
			}
		}
	}
	if set == 0 {
		return credentialError("no credential field is set")
	}
	if c.AccessKeyID != "" && !awsKeyIDRE.MatchString(c.AccessKeyID) {
		return credentialError("access_key_id is not an AWS access key id")
	}
	if c.HookSecret != "" && len(c.HookSecret) < detectors.MinHookSecretBytes {
		return credentialError("hook_secret must be at least %d bytes", detectors.MinHookSecretBytes)
	}
	return nil
}

// MarshalCredential checks c's shape and returns the JSON the store seals.
func MarshalCredential(c Credential) (string, error) {
	if err := c.check(); err != nil {
		return "", err
	}
	b, err := json.Marshal(c) //nolint:gosec // G117: this JSON is the plaintext the store seals; it is never logged or sent
	if err != nil {
		return "", fmt.Errorf("detectorsnet.MarshalCredential: %w", err)
	}
	return string(b), nil
}

// ParseCredential reads a sealed credential's JSON (MarshalCredential's
// output). An unknown field, an oversize document or a bad shape is refused.
func ParseCredential(raw string) (Credential, error) {
	if len(raw) > maxCredentialJSON {
		return Credential{}, credentialError("credential document is over %d bytes", maxCredentialJSON)
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	var c Credential
	if err := dec.Decode(&c); err != nil {
		return Credential{}, credentialError("credential document is not the credential JSON")
	}
	if dec.More() {
		return Credential{}, credentialError("credential document has trailing data")
	}
	if err := c.check(); err != nil {
		return Credential{}, err
	}
	return c, nil
}

// ValidateCredential checks c against a's row: every field the row requires
// (detectors.CredentialRequired) is present, no field the row does not use is
// set, and the shared shape rules hold. The refusal names fields, never
// values.
func ValidateCredential(a detectors.Adapter, c Credential) error {
	uses := map[string]bool{}
	for _, f := range a.Credential {
		uses[f] = true
	}
	for _, f := range c.fields() {
		if f[1] != "" && !uses[f[0]] {
			return credentialError("%s does not apply to a %s detector", f[0], a.Kind)
		}
	}
	have := map[string]bool{}
	for _, f := range c.fields() {
		have[f[0]] = f[1] != ""
	}
	for _, f := range detectors.CredentialRequired(a) {
		if !have[f] {
			return credentialError("%s is required for a %s detector", f, a.Kind)
		}
	}
	return c.check()
}
