package aigwadmin

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// TokenPrefix is the prefix of an organization admin API token (the org
// server's internal/orgserver/apitoken.Prefix; pinned by prefix_pin_test.go).
// The AI gateway admin routes accept such a token when it carries the
// admin:aigateway permission.
const TokenPrefix = "sbo-at-"

// TokenEnv is the environment variable the admin token ladder reads.
const TokenEnv = "OBSERVER_ORG_API_TOKEN" //nolint:gosec // G101: a variable name, not a credential

// KeystoreService and KeystoreRecord name where `observer aigateway token
// set` keeps the admin token on this machine (internal/keystore; the
// service is listed in keystore's services table).
const (
	KeystoreService = "sbo-aigateway-admin-v1"
	KeystoreRecord  = "org-api-token"
)

// maxCredentialBytes bounds a token or a provider key read from any source.
const maxCredentialBytes = 8 << 10

// Source names where a credential came from. It is the only thing about a
// credential that is ever printed.
type Source string

// The sources, in ladder order.
const (
	SourceStdin    Source = "stdin"
	SourceFile     Source = "file"
	SourceEnv      Source = "environment"
	SourceKeychain Source = "keychain"
)

// Token is an organization admin API token. Its printed forms are redacted;
// Reveal is the one way to read it, for the Authorization header.
type Token struct {
	value  string
	source Source
}

// Reveal returns the token itself. Call it only to build a request header.
func (t Token) Reveal() string { return t.value }

// Source is where the token came from.
func (t Token) Source() Source { return t.source }

// IsZero reports whether no token is held.
func (t Token) IsZero() bool { return t.value == "" }

// String is the redacted form.
func (t Token) String() string { return "[admin API token from " + string(t.source) + "]" }

// GoString is the redacted form.
func (t Token) GoString() string { return t.String() }

// MarshalJSON is the redacted form.
func (t Token) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }

// Secret is a provider key (the upstream's credential) on its way to the
// organization, which seals it. Its printed forms are redacted.
type Secret struct {
	value  string
	source Source
}

// Reveal returns the key itself. Call it only to build the request body.
func (s Secret) Reveal() string { return s.value }

// Source is where the key came from.
func (s Secret) Source() Source { return s.source }

// IsZero reports whether no key is held.
func (s Secret) IsZero() bool { return s.value == "" }

// String is the redacted form.
func (s Secret) String() string { return "[provider key from " + string(s.source) + "]" }

// GoString is the redacted form.
func (s Secret) GoString() string { return s.String() }

// MarshalJSON is the redacted form.
func (s Secret) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }

// Input is one source's raw value, already read by the caller. Present
// is true when the source was asked for (a flag given, a variable set, a
// keychain record found), even when its value is empty, so an empty stdin is
// an error rather than a silent fall-through.
type Input struct {
	Source  Source
	Present bool
	Value   string
	// Name is the file path or variable name, for the error text only.
	Name string
}

// ErrNoToken is the ladder's answer when no source holds a token.
var ErrNoToken = errors.New("no organization admin API token: create one with the admin:aigateway permission in your organization's dashboard (AI Gateway > Virtual keys > Admin API tokens), then run `observer aigateway token set` and paste it, or set " + TokenEnv + ", or pass --token-file or --token-stdin")

// ErrNoSecret is the provider key ladder's answer when no source holds a key.
var ErrNoSecret = errors.New("no provider key: pass --key-stdin and paste it, --key-file <path>, or --key-env <VARIABLE> (the key is never read from the command line)")

// ResolveToken walks the admin token ladder top-down: the first present
// candidate decides. Candidates are in ladder order (stdin, file,
// environment, keychain); a present candidate whose value is not a
// well-formed admin token is refused, never skipped, and the refusal never
// repeats the value.
func ResolveToken(inputs []Input) (Token, error) {
	for _, c := range inputs {
		if !c.Present {
			continue
		}
		v, err := cleanCredential(c, "admin API token")
		if err != nil {
			return Token{}, err
		}
		if !strings.HasPrefix(v, TokenPrefix) {
			return Token{}, fmt.Errorf("the value from %s is not an organization admin API token (those start with %q); nothing was sent", describe(c), TokenPrefix)
		}
		return Token{value: v, source: c.Source}, nil
	}
	return Token{}, ErrNoToken
}

// ResolveSecret walks the provider key ladder the same way. A value that
// looks like an organization admin API token or an AI gateway key is
// refused: neither is a provider key, and sending one to be sealed as an
// upstream credential would be a mistake worth stopping.
func ResolveSecret(inputs []Input) (Secret, error) {
	for _, c := range inputs {
		if !c.Present {
			continue
		}
		v, err := cleanCredential(c, "provider key")
		if err != nil {
			return Secret{}, err
		}
		for _, p := range []string{TokenPrefix, GatewayKeyPrefix} {
			if strings.HasPrefix(v, p) {
				return Secret{}, fmt.Errorf("the value from %s is a superbased key (%s...), not the provider's own key; nothing was sent", describe(c), p)
			}
		}
		return Secret{value: v, source: c.Source}, nil
	}
	return Secret{}, ErrNoSecret
}

// GatewayKeyPrefix is the prefix of an AI gateway virtual key.
const GatewayKeyPrefix = "sbo-vk-"

// cleanCredential trims one candidate's value and checks its shape: not
// empty, bounded, one line with no inner whitespace or control characters.
func cleanCredential(c Input, what string) (string, error) {
	v := strings.TrimSpace(c.Value)
	switch {
	case v == "":
		return "", fmt.Errorf("the %s from %s is empty", what, describe(c))
	case len(v) > maxCredentialBytes:
		return "", fmt.Errorf("the %s from %s is longer than %d bytes", what, describe(c), maxCredentialBytes)
	}
	for _, r := range v {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("the %s from %s holds whitespace or a control character; it must be one line", what, describe(c))
		}
	}
	return v, nil
}

func describe(c Input) string {
	if c.Name != "" {
		return string(c.Source) + " (" + c.Name + ")"
	}
	return string(c.Source)
}

// Redact replaces every occurrence of each non-empty secret in s with
// "[redacted]". The service passes every server-supplied message through
// it before the message can reach output, as a second line of defence.
func Redact(s string, secrets ...string) string {
	for _, sec := range secrets {
		if len(sec) >= 4 {
			s = strings.ReplaceAll(s, sec, "[redacted]")
		}
	}
	return s
}
