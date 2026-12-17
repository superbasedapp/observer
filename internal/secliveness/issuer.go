package secliveness

import (
	"encoding/json"
	"regexp"
	"slices"
	"time"
)

// ComponentID is the component that owns the check.
const ComponentID = "security.secret-check"

// UserAgent is the one User-Agent the check sends (GitHub refuses a request
// without one). It names the product, nothing about the machine or person.
const UserAgent = "superbased-observer-secret-check/1"

// Timeout bounds one check, connection and answer together.
const Timeout = 10 * time.Second

// MaxBody is how much of an answer is read to find the issuer's error code;
// the rest is never read, and what was read is discarded once Code ran.
const MaxBody = 8 << 10

// Verdict is the answer a person sees.
type Verdict string

// The three verdicts. Anything that is not a clear yes or no from the issuer
// is VerdictUnknown, never VerdictRefused.
const (
	VerdictWorks   Verdict = "works"
	VerdictRefused Verdict = "refused"
	VerdictUnknown Verdict = "unknown"
)

// Reason says why a verdict was reached, or why nothing was sent.
type Reason string

// The reasons. The first seven follow a request that was sent; the last four
// mean nothing was sent.
const (
	ReasonAccepted     Reason = "accepted"
	ReasonNoPermission Reason = "no_permission"
	ReasonRejected     Reason = "rejected"
	ReasonRateLimited  Reason = "rate_limited"
	ReasonUnexpected   Reason = "unexpected_answer"
	ReasonNetwork      Reason = "network"
	ReasonPairMismatch Reason = "pair_mismatch"

	ReasonGone           Reason = "value_gone"
	ReasonPairMissing    Reason = "pair_missing"
	ReasonNotCheckable   Reason = "not_checkable"
	ReasonFileUnreadable Reason = "file_unreadable"
)

// Sent reports whether the reason follows a request that was sent.
func (r Reason) Sent() bool {
	switch r {
	case ReasonGone, ReasonPairMissing, ReasonNotCheckable, ReasonFileUnreadable:
		return false
	}
	return true
}

// The detector types (internal/scrub) the table recognizes.
const (
	TypeGitHubPAT      = "github_pat"
	TypeGitHubPATFine  = "github_pat_fine"
	TypeAWSKeyID       = "aws_access_key"
	TypeAWSSecret      = "aws_secret_key"
	TypeSlackToken     = "slack_token"
	TypePrefixedAPIKey = "api_key_prefixed" //nolint:gosec // G101: a detector type name, not a credential.
)

// The generic assignment types (internal/scrub): a value assigned to a
// secret-looking name (SLACK_BOT_TOKEN=xoxb-..., "api_key": "sk_live_...").
// No issuer row owns them: once the value is read again, its own shape
// decides which row checks it, if any. AWS is never checked from them (it
// needs its key id and secret as a typed pair).
const (
	TypeSecretAssignment = "secret_assignment"
	TypeAPIKeyAssignment = "api_key_assignment"
	TypeEnvSecretValue   = "env_secret_value"
)

var genericTypes = []string{TypeSecretAssignment, TypeAPIKeyAssignment, TypeEnvSecretValue}

// Generic reports whether typ is a generic assignment type, whose issuer is
// known only from the value.
func Generic(typ string) bool { return slices.Contains(genericTypes, typ) }

// GenericTypes are the generic assignment types.
func GenericTypes() []string { return slices.Clone(genericTypes) }

// Header is one request header.
type Header struct{ Name, Value string }

// Request is the one request a check sends: to https://Host+Path. It holds
// the value in a header while the check runs; String and GoString leave the
// headers and body out, so formatting a Request never prints a value.
type Request struct {
	Method string
	Host   string
	Path   string
	Header []Header
	Body   string
}

// String names the request without its headers or body.
func (r Request) String() string { return r.Method + " https://" + r.Host + r.Path }

// GoString is String, so %#v prints no value either.
func (r Request) GoString() string { return r.String() }

// Answer is what came back, reduced to what the rules read. The body is
// never kept: Issuer.Code reads a bounded prefix into Code and the caller
// drops it.
type Answer struct {
	Status int
	// Code is the issuer's error code from the body ("" when none).
	Code string
	// RateLimited: a Retry-After header, or a rate limit header at zero.
	RateLimited bool
	// Failed: no answer (DNS, connection, TLS, timeout, a redirect refused).
	Failed bool
}

// Credential is the value of one finding, in memory for one check. For AWS,
// Value is the access key id and Secret the secret access key found in the
// same file; Secret is never sent, only a signature made with it.
type Credential struct {
	Type   string
	Value  string
	Secret string
}

// String never prints the value.
func (c Credential) String() string { return "credential(" + c.Type + ")" }

// GoString is String.
func (c Credential) GoString() string { return c.String() }

// rule is one row of an issuer's answer table, walked top-down.
type rule struct {
	status  int      // 0 matches any status
	codes   []string // nil matches any code
	limited bool     // matches only a rate-limited answer
	verdict Verdict
	reason  Reason
}

func (r rule) match(a Answer) bool {
	if r.status != 0 && r.status != a.Status {
		return false
	}
	if r.codes != nil && !slices.Contains(r.codes, a.Code) {
		return false
	}
	return !r.limited || a.RateLimited
}

// Issuer is one row of the table.
type Issuer struct {
	ID   string
	Name string
	// Types are the detector types whose findings this issuer may check.
	Types []string
	// Host is the one host the request goes to, over HTTPS.
	Host   string
	Method string
	Path   string
	// RevokeURL is the issuer's own page for revoking or rotating a key.
	RevokeURL string
	// Sends says in plain words what the request carries (the accept text).
	Sends string
	// Pair: the check needs a second value from the same file (AWS).
	Pair bool
	// RefusedNote is added to a refused answer's words ("" for none).
	RefusedNote string

	shape   func(typ, value string) bool
	headers func(c Credential, host string, now time.Time) []Header
	body    string
	code    func(body []byte) string
	rules   []rule
}

// Build returns the request that checks c, signed at now where the issuer
// signs.
func (i Issuer) Build(c Credential, now time.Time) Request {
	return Request{Method: i.Method, Host: i.Host, Path: i.Path, Header: i.headers(c, i.Host, now), Body: i.body}
}

// Code extracts the issuer's error code from a bounded body prefix: a
// closed set of characters, at most 64 of them; "" when there is none.
func (i Issuer) Code(body []byte) string {
	if i.code == nil {
		return ""
	}
	return cleanCode(i.code(body))
}

// Judge turns an answer into a verdict with the issuer's rows. No answer, or
// one no row names, is VerdictUnknown.
func Judge(i Issuer, a Answer) (Verdict, Reason) {
	if a.Failed {
		return VerdictUnknown, ReasonNetwork
	}
	for _, r := range i.rules {
		if r.match(a) {
			return r.verdict, r.reason
		}
	}
	return VerdictUnknown, ReasonUnexpected
}

var codeChars = regexp.MustCompile(`^[A-Za-z0-9_.]{1,64}$`)

func cleanCode(s string) string {
	if codeChars.MatchString(s) {
		return s
	}
	return ""
}

func bearer(c Credential, _ string, _ time.Time) []Header {
	return []Header{{"Authorization", "Bearer " + c.Value}, {"User-Agent", UserAgent}}
}

var (
	githubClassic = regexp.MustCompile(`^gh[pous]_[A-Za-z0-9]{20,255}$`)
	githubFine    = regexp.MustCompile(`^github_pat_[A-Za-z0-9_]{22,255}$`)
	awsKeyID      = regexp.MustCompile(`^AKIA[0-9A-Z]{16}$`)
	awsSecret     = regexp.MustCompile(`^[A-Za-z0-9/+=]{30,128}$`)
	slackChecked  = regexp.MustCompile(`^(?:xox[bpao]|xapp)-[0-9A-Za-z-]{10,255}$`)
	stripeSecret  = regexp.MustCompile(`^(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,255}$`)
)

// rateLimitedRows are the rows every issuer shares for a throttled answer.
var rateLimitedRow = rule{status: 429, verdict: VerdictUnknown, reason: ReasonRateLimited}

// stripeProbeID is a customer id no account has: Stripe checks the key
// before it looks the id up, so a key it accepts gets "no such customer" and
// no account data comes back.
const stripeProbeID = "cus_superbasedsecretcheck"

// issuers is the table, one row per issuer (plan section 3, S9).
var issuers = []Issuer{
	{
		// The token's own user: the least a token can be asked. A GitHub App
		// installation token gets 403 there, which still means it works. A
		// refresh token (ghr_) cannot call the API and is not checked.
		ID: "github", Name: "GitHub", Types: []string{TypeGitHubPAT, TypeGitHubPATFine},
		Host: "api.github.com", Method: "GET", Path: "/user",
		RevokeURL: "https://github.com/settings/tokens",
		Sends:     "GET https://api.github.com/user with the token in the Authorization header",
		shape: func(typ, v string) bool {
			if typ == TypeGitHubPATFine {
				return githubFine.MatchString(v)
			}
			return githubClassic.MatchString(v)
		},
		headers: func(c Credential, host string, now time.Time) []Header {
			return append(bearer(c, host, now), Header{"Accept", "application/vnd.github+json"}, Header{"X-GitHub-Api-Version", "2022-11-28"})
		},
		rules: []rule{
			{status: 403, limited: true, verdict: VerdictUnknown, reason: ReasonRateLimited},
			rateLimitedRow,
			{status: 200, verdict: VerdictWorks, reason: ReasonAccepted},
			{status: 401, verdict: VerdictRefused, reason: ReasonRejected},
			{status: 403, verdict: VerdictWorks, reason: ReasonNoPermission},
		},
	},
	{
		// STS GetCallerIdentity needs no permission and changes nothing. The
		// secret access key is never sent: the request is signed with it
		// (SigV4) and carries only the key id and the signature.
		ID: "aws", Name: "AWS", Types: []string{TypeAWSKeyID, TypeAWSSecret},
		Host: "sts.amazonaws.com", Method: "POST", Path: "/",
		RevokeURL:   "https://console.aws.amazon.com/iam/home#/security_credentials",
		Sends:       "POST https://sts.amazonaws.com/ (GetCallerIdentity) with the access key id and a signature made with the secret key; the secret key itself is never sent",
		Pair:        true,
		RefusedNote: "AWS's global endpoint was asked; a key from AWS China or GovCloud is not known there.",
		shape: func(typ, v string) bool {
			if typ == TypeAWSKeyID {
				return awsKeyID.MatchString(v)
			}
			return awsSecret.MatchString(v)
		},
		headers: func(c Credential, host string, now time.Time) []Header {
			return signSTS(c.Value, c.Secret, host, stsBody, now)
		},
		body: stsBody,
		code: func(b []byte) string {
			if m := awsCode.FindSubmatch(b); m != nil {
				return string(m[1])
			}
			return ""
		},
		rules: []rule{
			{codes: []string{"Throttling", "ThrottlingException", "RequestLimitExceeded"}, verdict: VerdictUnknown, reason: ReasonRateLimited},
			rateLimitedRow,
			{status: 200, verdict: VerdictWorks, reason: ReasonAccepted},
			{codes: []string{"InvalidClientTokenId"}, verdict: VerdictRefused, reason: ReasonRejected},
			{codes: []string{"SignatureDoesNotMatch"}, verdict: VerdictUnknown, reason: ReasonPairMismatch},
			{status: 403, codes: []string{"AccessDenied"}, verdict: VerdictWorks, reason: ReasonNoPermission},
		},
	},
	{
		// auth.test only says who the token is. Slack answers 200 either way
		// and puts the outcome in the body's ok and error fields. Refresh
		// and configuration tokens (xoxe-, xoxr-, xoxs-) are not checked.
		ID: "slack", Name: "Slack", Types: []string{TypeSlackToken},
		Host: "slack.com", Method: "POST", Path: "/api/auth.test",
		RevokeURL: "https://api.slack.com/apps",
		Sends:     "POST https://slack.com/api/auth.test with the token in the Authorization header",
		shape:     func(_, v string) bool { return slackChecked.MatchString(v) },
		headers: func(c Credential, host string, now time.Time) []Header {
			return append(bearer(c, host, now), Header{"Content-Type", "application/x-www-form-urlencoded"})
		},
		code: func(b []byte) string {
			var r struct {
				OK    bool   `json:"ok"`
				Error string `json:"error"`
			}
			if json.Unmarshal(b, &r) != nil {
				return ""
			}
			if r.OK {
				return "ok"
			}
			return r.Error
		},
		rules: []rule{
			rateLimitedRow,
			{status: 200, codes: []string{"ok"}, verdict: VerdictWorks, reason: ReasonAccepted},
			{status: 200, codes: []string{"invalid_auth", "not_authed", "token_revoked", "account_inactive", "token_expired"}, verdict: VerdictRefused, reason: ReasonRejected},
			{status: 200, codes: []string{"missing_scope"}, verdict: VerdictWorks, reason: ReasonNoPermission},
			{status: 200, codes: []string{"ratelimited"}, verdict: VerdictUnknown, reason: ReasonRateLimited},
		},
	},
	{
		// A customer id no account has: an accepted key gets 404 "no such
		// customer", so no account data comes back at all. A restricted key
		// without the customers permission gets 403, which still works.
		// Publishable keys (pk_) are public by design and not checked.
		ID: "stripe", Name: "Stripe", Types: []string{TypePrefixedAPIKey},
		Host: "api.stripe.com", Method: "GET", Path: "/v1/customers/" + stripeProbeID,
		RevokeURL: "https://dashboard.stripe.com/apikeys",
		Sends:     "GET https://api.stripe.com/v1/customers/" + stripeProbeID + " (a customer id no account has) with the key in the Authorization header",
		shape:     func(_, v string) bool { return stripeSecret.MatchString(v) },
		headers:   bearer,
		code: func(b []byte) string {
			var r struct {
				Error struct {
					Code string `json:"code"`
					Type string `json:"type"`
				} `json:"error"`
			}
			if json.Unmarshal(b, &r) != nil {
				return ""
			}
			if r.Error.Code != "" {
				return r.Error.Code
			}
			return r.Error.Type
		},
		rules: []rule{
			rateLimitedRow,
			{status: 404, codes: []string{"resource_missing"}, verdict: VerdictWorks, reason: ReasonAccepted},
			{status: 200, verdict: VerdictWorks, reason: ReasonAccepted},
			{status: 401, verdict: VerdictRefused, reason: ReasonRejected},
			{status: 403, verdict: VerdictWorks, reason: ReasonNoPermission},
		},
	},
}

var awsCode = regexp.MustCompile(`<Code>([A-Za-z0-9_.]{1,64})</Code>`)

// Issuers returns the table, in order.
func Issuers() []Issuer { return slices.Clone(issuers) }

// Hosts returns every host the table may send to: the network package
// refuses any other.
func Hosts() []string {
	out := make([]string, 0, len(issuers))
	for _, i := range issuers {
		out = append(out, i.Host)
	}
	return out
}

// Checkable reports whether some issuer row may check a finding of the
// detector type (the page shows the button). Whether this finding's own
// value is checkable is only known once the value is read (For).
func Checkable(typ string) bool {
	_, ok := ForType(typ)
	return ok || Generic(typ)
}

// ForType is the issuer whose row covers the detector type typ (each type
// belongs to one row), before the value is read: it names the issuer whose
// accept the check needs. A value of that type may still turn out not to be
// checkable (a Stripe publishable key), which For decides.
func ForType(typ string) (Issuer, bool) {
	for _, i := range issuers {
		if slices.Contains(i.Types, typ) {
			return i, true
		}
	}
	return Issuer{}, false
}

// For returns the issuer that checks a value of the detector type; false
// when no row recognizes it (then nothing is sent).
func For(typ, value string) (Issuer, bool) {
	i, _, ok := forValue(typ, value)
	return i, ok
}

// forValue is For with the issuer's own type the value has: typ itself, or
// for a generic assignment type the row type whose shape the value matches.
func forValue(typ, value string) (Issuer, string, bool) {
	for _, i := range issuers {
		if slices.Contains(i.Types, typ) && i.shape(typ, value) {
			return i, typ, true
		}
	}
	if !Generic(typ) {
		return Issuer{}, "", false
	}
	for _, i := range issuers {
		if i.Pair {
			continue
		}
		for _, t := range i.Types {
			if i.shape(t, value) {
				return i, t, true
			}
		}
	}
	return Issuer{}, "", false
}

// ByID returns the row with the id.
func ByID(id string) (Issuer, bool) {
	for _, i := range issuers {
		if i.ID == id {
			return i, true
		}
	}
	return Issuer{}, false
}

// Words is the plain sentence a person reads for a result; issuer is the
// row that was asked (the zero Issuer when none was).
func Words(r Reason, issuer Issuer) string {
	name := issuer.Name
	if name == "" {
		name = "The issuer"
	}
	switch r {
	case ReasonAccepted:
		return "Still works: " + name + " accepted the key. Revoke it on " + name + "'s own page, then close the finding."
	case ReasonNoPermission:
		return "Still works: " + name + " knows the key. It lacks the permission the check asked for, but it is valid. Revoke it on " + name + "'s own page, then close the finding."
	case ReasonRejected:
		s := "Refused: " + name + " does not accept the key now. The finding stays open: the secret is still in the history, and you close it when you are sure."
		if issuer.RefusedNote != "" {
			s += " " + issuer.RefusedNote
		}
		return s
	case ReasonRateLimited:
		return "Could not tell: " + name + " asked to slow down. Try again later."
	case ReasonNetwork:
		return "Could not tell: " + name + " could not be reached."
	case ReasonPairMismatch:
		return "Could not tell: AWS knows the key id, but the secret next to it in the file is not its secret."
	case ReasonGone:
		return "Could not tell: the secret is no longer in the file, so nothing was sent."
	case ReasonPairMissing:
		return "Could not tell: AWS needs the key id and its secret from the same file, and only one of them is there. Nothing was sent."
	case ReasonNotCheckable:
		return "Could not tell: this kind of key cannot be checked (Observer checks GitHub, AWS, Slack and Stripe keys). Nothing was sent."
	case ReasonFileUnreadable:
		return "Could not tell: the file could not be read. Nothing was sent."
	}
	return "Could not tell: " + name + " gave an answer that says neither yes nor no."
}

// AcceptText is what a person accepts for one issuer, on both surfaces:
// what is sent and to whom. Each issuer has its own accept, so accepting
// GitHub never lets a check send a key to AWS.
func AcceptText(i Issuer) string {
	return "Asking " + i.Name + " whether a key in a secret finding still works sends one request to " + i.Name + " and nobody else, only when you start it from the command line or a finding's drawer, never on a schedule and never by an agent: " + i.Sends + ".\nThe value is read again from the file at that moment, used for that one request and forgotten: it is never stored, logged or shown. The answer's body is discarded; only the verdict (still works, refused or could not tell) and its time are kept on this machine. " + i.Name + " sees a request with your key from this machine's address."
}
