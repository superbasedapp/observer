package idjag

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dpop/jose"
)

// TypIDJAG is the JWT header typ an ID-JAG carries.
const TypIDJAG = "oauth-id-jag+jwt"

// Bounds.
const (
	// MaxAssertionBytes caps the compact assertion.
	MaxAssertionBytes = 8 << 10
	// DefaultSkew is the clock skew allowed on exp and iat when the policy
	// names none.
	DefaultSkew = 60 * time.Second
	// DefaultMaxLifetime bounds exp - iat when the policy names none: an
	// ID-JAG is short-lived.
	DefaultMaxLifetime = 10 * time.Minute
)

// ErrInvalidGrant is wrapped by every refusal; the code says which check
// refused (Error.Code).
var ErrInvalidGrant = errors.New("idjag: invalid identity assertion grant")

// Code names the check that refused an assertion.
type Code string

// The refusal codes, one per check.
const (
	CodeMalformed   Code = "malformed"
	CodeType        Code = "type"
	CodeAlgorithm   Code = "algorithm"
	CodeIssuer      Code = "issuer"
	CodeUnknownKey  Code = "unknown_key"
	CodeSignature   Code = "signature"
	CodeAudience    Code = "audience"
	CodeClient      Code = "client"
	CodeSubject     Code = "subject"
	CodeExpired     Code = "expired"
	CodeNotYetValid Code = "not_yet_valid"
	CodeLifetime    Code = "lifetime"
	CodeJTI         Code = "jti"
	CodeReplayed    Code = "replayed"
)

// Error is a refusal: the check's code and an explanation that never quotes
// the assertion.
type Error struct {
	Code Code
	Msg  string
}

func (e *Error) Error() string { return "idjag: " + string(e.Code) + ": " + e.Msg }

// Is makes every refusal errors.Is(err, ErrInvalidGrant).
func (e *Error) Is(target error) bool { return target == ErrInvalidGrant }

func refuse(c Code, format string, a ...any) error {
	return &Error{Code: c, Msg: fmt.Sprintf(format, a...)}
}

// CodeOf returns a refusal's code ("" for any other error).
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// TrustedIssuer is one identity provider the resource authorization server
// accepts ID-JAGs from, with its public signing keys (the keys an
// agent_trust_issuer row would hold or fetch; see the design note).
type TrustedIssuer struct {
	Issuer string
	Keys   []jose.JWK
}

// Policy is the resource authorization server's trust policy.
type Policy struct {
	// Issuers is the issuer allowlist with each issuer's keys.
	Issuers []TrustedIssuer
	// Audience is this resource authorization server's issuer identifier:
	// an ID-JAG's aud must contain it.
	Audience string
	// Algs is the algorithm allowlist (empty: jose.DefaultAlgs(), which
	// never holds "none").
	Algs jose.AlgSet
	// Skew is the clock skew allowed on exp and iat (0: DefaultSkew).
	Skew time.Duration
	// MaxLifetime bounds exp - iat (0: DefaultMaxLifetime).
	MaxLifetime time.Duration
}

// Seen records jti from issuer until exp and reports whether it was
// recorded before (a replay). It is injected (a store, a cache); an error
// fails the verification closed.
type Seen func(issuer, jti string, exp time.Time) (replayed bool, err error)

// Request is one assertion to verify.
type Request struct {
	// Assertion is the compact ID-JAG (the jwt-bearer grant's assertion).
	Assertion string
	// ClientID is the client the resource authorization server
	// authenticated: the ID-JAG's client_id must name it.
	ClientID string
	// Now is the verification time.
	Now time.Time
}

// Grant is a verified ID-JAG's content.
type Grant struct {
	Issuer    string
	Subject   string
	ClientID  string
	Audience  string
	JTI       string
	Resource  []string
	Scopes    []string
	IssuedAt  time.Time
	ExpiresAt time.Time
	// AuthTime is when the user authenticated at the IdP (zero when the
	// assertion does not say).
	AuthTime time.Time
}

// claims is the ID-JAG claim set as decoded.
type claims struct {
	Iss      string          `json:"iss"`
	Sub      string          `json:"sub"`
	Aud      json.RawMessage `json:"aud"`
	ClientID string          `json:"client_id"`
	JTI      string          `json:"jti"`
	Exp      *int64          `json:"exp"`
	Iat      *int64          `json:"iat"`
	AuthTime *int64          `json:"auth_time"`
	Resource json.RawMessage `json:"resource"`
	Scope    string          `json:"scope"`
}

// state is one verification's state as the checks fill it.
type state struct {
	p      Policy
	seen   Seen
	req    Request
	jws    *jose.JWS
	c      claims
	issuer TrustedIssuer
	key    jose.JWK
	grant  Grant
}

// check is one row of checks.
type check struct {
	name string
	run  func(s *state) error
}

// checks is the verification, walked top-down (one test per row). The
// issuer is read from the unverified claims only to select its keys; nothing
// from the claims is trusted until the signature row passed. The jti row is
// last, so a jti is recorded only for an assertion every other row passed.
var checks = []check{
	{"parse", func(s *state) error {
		j, err := jose.Parse(s.req.Assertion, MaxAssertionBytes)
		if err != nil {
			return refuse(CodeMalformed, "the assertion is not a compact JWS")
		}
		s.jws = j
		return nil
	}},
	{"typ", func(s *state) error {
		typ := strings.ToLower(s.jws.Header.Typ)
		if typ != TypIDJAG && typ != "application/"+TypIDJAG {
			return refuse(CodeType, "typ %q is not %s", s.jws.Header.Typ, TypIDJAG)
		}
		if s.jws.Header.JWK != nil {
			return refuse(CodeMalformed, "an ID-JAG never embeds its key")
		}
		return nil
	}},
	{"alg", func(s *state) error {
		if !s.p.algs().Allows(s.jws.Header.Alg) {
			return refuse(CodeAlgorithm, "alg %q is not allowed", s.jws.Header.Alg)
		}
		return nil
	}},
	{"claims", func(s *state) error {
		if err := jose.DecodeClaims(s.jws.Payload, &s.c); err != nil {
			return refuse(CodeMalformed, "the claim set does not decode strictly")
		}
		return nil
	}},
	{"issuer", func(s *state) error {
		for _, ti := range s.p.Issuers {
			if ti.Issuer != "" && ti.Issuer == s.c.Iss {
				s.issuer = ti
				return nil
			}
		}
		return refuse(CodeIssuer, "the issuer is not trusted")
	}},
	{"key", func(s *state) error {
		kid := s.jws.Header.Kid
		if kid == "" {
			return refuse(CodeUnknownKey, "the assertion names no key id")
		}
		for _, k := range s.issuer.Keys {
			if k.Kid == kid {
				s.key = k
				return nil
			}
		}
		return refuse(CodeUnknownKey, "the issuer has no key %q", kid)
	}},
	{"signature", func(s *state) error {
		if err := s.jws.Verify(s.p.algs(), s.key); err != nil {
			return refuse(CodeSignature, "the signature does not verify under the issuer's key")
		}
		return nil
	}},
	{"audience", func(s *state) error {
		// Draft -06 section 4.4.1: aud MUST contain this resource
		// authorization server's issuer identifier.
		auds, ok := stringOrList(s.c.Aud)
		if ok && s.p.Audience != "" {
			for _, a := range auds {
				if a == s.p.Audience {
					s.grant.Audience = a
					return nil
				}
			}
		}
		return refuse(CodeAudience, "aud does not contain this authorization server")
	}},
	{"client", func(s *state) error {
		if s.c.ClientID == "" || s.c.ClientID != s.req.ClientID {
			return refuse(CodeClient, "client_id does not name the authenticated client")
		}
		return nil
	}},
	{"subject", func(s *state) error {
		if strings.TrimSpace(s.c.Sub) == "" {
			return refuse(CodeSubject, "sub is missing")
		}
		return nil
	}},
	{"times", func(s *state) error {
		if s.c.Exp == nil || s.c.Iat == nil {
			return refuse(CodeMalformed, "exp and iat are required")
		}
		exp, iat := time.Unix(*s.c.Exp, 0), time.Unix(*s.c.Iat, 0)
		skew := s.p.skew()
		switch {
		case !s.req.Now.Before(exp.Add(skew)):
			return refuse(CodeExpired, "the assertion expired")
		case iat.After(s.req.Now.Add(skew)):
			return refuse(CodeNotYetValid, "the assertion was issued in the future")
		case exp.Sub(iat) > s.p.maxLifetime() || !exp.After(iat):
			return refuse(CodeLifetime, "the assertion's lifetime is not between 0 and %s", s.p.maxLifetime())
		}
		s.grant.IssuedAt, s.grant.ExpiresAt = iat, exp
		if s.c.AuthTime != nil {
			s.grant.AuthTime = time.Unix(*s.c.AuthTime, 0)
		}
		return nil
	}},
	{"grant", func(s *state) error {
		res, ok := stringOrList(s.c.Resource)
		if !ok {
			return refuse(CodeMalformed, "resource is not a string or a list of strings")
		}
		s.grant.Issuer, s.grant.Subject, s.grant.ClientID, s.grant.JTI = s.c.Iss, s.c.Sub, s.c.ClientID, s.c.JTI
		s.grant.Resource, s.grant.Scopes = res, strings.Fields(s.c.Scope)
		return nil
	}},
	{"jti", func(s *state) error {
		if strings.TrimSpace(s.c.JTI) == "" {
			return refuse(CodeJTI, "jti is missing")
		}
		if s.seen == nil {
			return refuse(CodeJTI, "no jti record is wired, so a replay cannot be refused")
		}
		replayed, err := s.seen(s.c.Iss, s.c.JTI, s.grant.ExpiresAt)
		if err != nil {
			return fmt.Errorf("idjag: the jti record failed: %w", err)
		}
		if replayed {
			return refuse(CodeReplayed, "this assertion was already used")
		}
		return nil
	}},
}

func (p Policy) algs() jose.AlgSet {
	if p.Algs.Empty() {
		return jose.DefaultAlgs()
	}
	return p.Algs
}

func (p Policy) skew() time.Duration {
	if p.Skew <= 0 {
		return DefaultSkew
	}
	return p.Skew
}

func (p Policy) maxLifetime() time.Duration {
	if p.MaxLifetime <= 0 {
		return DefaultMaxLifetime
	}
	return p.MaxLifetime
}

// stringOrList reads a JSON string or a list of strings (absent: empty).
func stringOrList(raw json.RawMessage) ([]string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, true
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{one}, one != ""
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, false
	}
	for _, v := range list {
		if v == "" {
			return nil, false
		}
	}
	return list, true
}

// Verify checks req.Assertion against the policy and returns its grant. Every
// refusal wraps ErrInvalidGrant and names its check (CodeOf); a failing jti
// record is returned as its own error (fail closed).
func Verify(p Policy, seen Seen, req Request) (Grant, error) {
	s := &state{p: p, seen: seen, req: req}
	for _, c := range checks {
		if err := c.run(s); err != nil {
			return Grant{}, err
		}
	}
	return s.grant, nil
}
