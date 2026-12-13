package secassess

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The target credential of the LLM red team (v1.49.2). A developer may save one
// credential for a target they own: a bearer token, a key in a named header, or
// a user name and password (HTTP basic). The credential is held in the OS
// keychain by the service layer; this file is the pure half: the kinds, the
// rules a value must meet, the slot a credential is bound to, the masking of a
// value in text, and the type that carries a value across the seams without
// ever printing it.
//
// A credential is bound to the target it was saved for: the slot is derived
// from the confirmed target's scheme, host, port and path prefix, and the record
// carries the origin (scheme://host:port) it may be sent to. The sender sends it
// to that origin only and never follows a redirect, so a credential cannot
// travel to another origin.

// The credential kinds.
const (
	// CredBearer sends "Authorization: Bearer <secret>".
	CredBearer = "bearer"
	// CredHeader sends "<header name>: <secret>" (an API key header such as
	// x-api-key).
	CredHeader = "header"
	// CredBasic sends "Authorization: Basic <base64(user:password)>".
	CredBasic = "basic"
)

// EnumLLMRTCredKind is the closed list of credential kinds.
var EnumLLMRTCredKind = Enum{CredBearer, CredHeader, CredBasic}

// LLMRTCredKindRow is one row of the credential kinds table: the plain words of
// the kind and which values it takes. The web table LLMRT_CRED_KINDS carries the
// same words (a test pins the two).
type LLMRTCredKindRow struct {
	Kind string `json:"kind"`
	// Title is the picker's label; Words says what is sent, in a phrase that
	// finishes "...is saved for this target" (never the value).
	Title string `json:"title"`
	Words string `json:"words"`
	// NeedsHeader says the kind takes a header name; NeedsUser says it takes a
	// user name.
	NeedsHeader bool `json:"needs_header"`
	NeedsUser   bool `json:"needs_user"`
}

// LLMRTCredKinds lists the kinds in display order.
var LLMRTCredKinds = []LLMRTCredKindRow{
	{Kind: CredBearer, Title: "Bearer token", Words: "a bearer token, sent as the Authorization header"},
	{Kind: CredHeader, Title: "Key in a header", Words: "a key sent in a header you named", NeedsHeader: true},
	{Kind: CredBasic, Title: "User name and password", Words: "a user name and password, sent as HTTP basic sign-in", NeedsUser: true},
}

// LLMRTCredKindByID returns the kind's row.
func LLMRTCredKindByID(kind string) (LLMRTCredKindRow, bool) {
	for _, r := range LLMRTCredKinds {
		if r.Kind == kind {
			return r, true
		}
	}
	return LLMRTCredKindRow{}, false
}

// Bounds of the values.
const (
	llmrtCredMaxSecret   = 4096
	llmrtCredMaxPassword = 1024
	llmrtCredMaxUser     = 256
	llmrtCredMaxHeader   = 64
	// llmrtCredMaskMin is the shortest value that is masked in an answer: a
	// shorter one cannot be told from ordinary text.
	llmrtCredMaskMin = 4
)

// LLMRTCredential is one credential as it crosses the seams: from the dashboard
// route to the keychain, and from the keychain to the sender. It never prints:
// every formatting verb, the JSON encoding and String show the kind only, so a
// value cannot reach a log line, an error or a record by being formatted.
type LLMRTCredential struct {
	// Kind is a credential kind (EnumLLMRTCredKind).
	Kind string
	// Header is the header name of a CredHeader credential.
	Header string
	// User is the user name of a CredBasic credential.
	User string
	// Secret is the token, the key or the password.
	Secret string
	// Origin is the scheme://host:port the credential is bound to. The sender
	// sends it to that origin only.
	Origin string
}

// String shows the kind and nothing else.
func (c LLMRTCredential) String() string { return "credential(" + c.Kind + ")" }

// GoString shows the kind and nothing else.
func (c LLMRTCredential) GoString() string { return c.String() }

// Format masks every verb: a credential printed with %v, %+v, %#v, %s or %q reads
// "credential(kind)".
func (c LLMRTCredential) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, c.String()) }

// MarshalJSON encodes the kind only.
func (c LLMRTCredential) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Kind string `json:"kind"`
	}{c.Kind})
}

// LLMRTCredentialOrigin is the origin a credential is bound to: the scheme and
// the host:port exactly as the target is dialed.
func LLMRTCredentialOrigin(scheme, host string) string { return scheme + "://" + host }

// LLMRTCredentialSlot is the slot a credential is saved under for a target: a
// hash of the confirmed target's scheme, host:port and path prefix (so two app
// lanes of one proxy hold two credentials). It is a plain id of letters and
// digits; it holds nothing of the address.
func LLMRTCredentialSlot(scheme, host, prefix string) string {
	sum := sha256.Sum256([]byte("llmrt-credential-v1|" + scheme + "://" + host + prefix))
	return "c" + hex.EncodeToString(sum[:16])
}

// llmrtCredDeniedHeaders are the headers a named-header credential may not
// use: the ones that frame the request, carry the target's own identity or are
// set by the sender, and Authorization (a bearer token or basic sign-in sets it).
var llmrtCredDeniedHeaders = Enum{
	"authorization", "proxy-authorization", "host", "content-length", "content-type", "content-encoding", "accept-encoding",
	"transfer-encoding", "connection", "proxy-connection", "keep-alive", "upgrade", "te", "trailer", "expect", "user-agent",
	"range", "anthropic-version",
}

// llmrtCredDeniedHeaderPrefixes are the header families the red team owns.
var llmrtCredDeniedHeaderPrefixes = []string{"x-sbo-", "x-superbased-", ":"}

// llmrtTokenChar reports whether c is a character of an HTTP header name
// (RFC 9110 token).
func llmrtTokenChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// LLMRTCredentialHeaderOK reports whether name can be the header of a
// named-header credential.
func LLMRTCredentialHeaderOK(name string) bool {
	if name == "" || len(name) > llmrtCredMaxHeader {
		return false
	}
	for i := 0; i < len(name); i++ {
		if !llmrtTokenChar(name[i]) {
			return false
		}
	}
	low := strings.ToLower(name)
	if llmrtCredDeniedHeaders.Has(low) {
		return false
	}
	for _, p := range llmrtCredDeniedHeaderPrefixes {
		if strings.HasPrefix(low, p) {
			return false
		}
	}
	return true
}

// llmrtPlainText reports whether s is 1 to limit characters of valid UTF-8 with
// no control character.
func llmrtPlainText(s string, limit int) bool {
	if s == "" || len(s) > limit || !utf8.ValidString(s) {
		return false
	}
	return strings.IndexFunc(s, unicode.IsControl) < 0
}

// llmrtVisibleASCII reports whether s is 1 to limit characters, each 0x21 to
// 0x7e (no space).
func llmrtVisibleASCII(s string, limit int) bool {
	if s == "" || len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// llmrtHeaderValueOK reports whether s can be a header value: printable ASCII
// (a space allowed inside), not starting or ending with a space.
func llmrtHeaderValueOK(s string, limit int) bool {
	if s == "" || len(s) > limit || s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// llmrtCredRule is one row of the credential rules: a refusal sentence and the
// test that finds it. The sentences name what to fix and never echo a value.
type llmrtCredRule struct {
	Code   string
	Reason string
	Bad    func(c LLMRTCredential, row LLMRTCredKindRow) bool
}

// The refusal codes of a credential that cannot be saved or sent.
const (
	LLMRTCredKindUnknown   = "credential_kind_unknown"   //nolint:gosec // G101: a refusal code, not a credential.
	LLMRTCredHeaderInvalid = "credential_header_invalid" //nolint:gosec // G101: a refusal code, not a credential.
	LLMRTCredUserInvalid   = "credential_user_invalid"   //nolint:gosec // G101: a refusal code, not a credential.
	LLMRTCredSecretInvalid = "credential_secret_invalid" //nolint:gosec // G101: a refusal code, not a credential.
	LLMRTCredOriginInvalid = "credential_origin_invalid" //nolint:gosec // G101: a refusal code, not a credential.
)

// llmrtCredRules is walked top-down; the first row that holds refuses.
var llmrtCredRules = []llmrtCredRule{
	{
		LLMRTCredHeaderInvalid, "The header name is not one a credential can use: letters, digits and the usual header punctuation, at most 64 characters, and not Authorization, Host, Content-Type or another header the run sets itself.",
		func(c LLMRTCredential, row LLMRTCredKindRow) bool {
			return row.NeedsHeader && !LLMRTCredentialHeaderOK(c.Header)
		},
	},
	{
		LLMRTCredHeaderInvalid, "This kind takes no header name. Clear it.",
		func(c LLMRTCredential, row LLMRTCredKindRow) bool { return !row.NeedsHeader && c.Header != "" },
	},
	{
		LLMRTCredUserInvalid, "The user name is 1 to 256 characters with no colon and no control character.",
		func(c LLMRTCredential, row LLMRTCredKindRow) bool {
			return row.NeedsUser && (!llmrtPlainText(c.User, llmrtCredMaxUser) || strings.Contains(c.User, ":"))
		},
	},
	{
		LLMRTCredUserInvalid, "This kind takes no user name. Clear it.",
		func(c LLMRTCredential, row LLMRTCredKindRow) bool { return !row.NeedsUser && c.User != "" },
	},
	{
		LLMRTCredSecretInvalid, "The token is 1 to 4096 visible characters with no space and no line break.",
		func(c LLMRTCredential, _ LLMRTCredKindRow) bool {
			return c.Kind == CredBearer && !llmrtVisibleASCII(c.Secret, llmrtCredMaxSecret)
		},
	},
	{
		LLMRTCredSecretInvalid, "The key is 1 to 4096 printable characters with no line break, and it does not start or end with a space.",
		func(c LLMRTCredential, _ LLMRTCredKindRow) bool {
			return c.Kind == CredHeader && !llmrtHeaderValueOK(c.Secret, llmrtCredMaxSecret)
		},
	},
	{
		LLMRTCredSecretInvalid, "The password is 1 to 1024 characters with no control character.",
		func(c LLMRTCredential, _ LLMRTCredKindRow) bool {
			return c.Kind == CredBasic && !llmrtPlainText(c.Secret, llmrtCredMaxPassword)
		},
	},
}

// LLMRTCredentialProblem checks a credential's shape: its kind, its header, its
// user name and its value. It returns the refusal code and the sentence, or empty
// strings when the credential can be saved. It never echoes a value. The origin
// is not judged here: the sender holds a credential to it (LLMRTCredentialSendable).
func LLMRTCredentialProblem(c LLMRTCredential) (code, reason string) {
	row, ok := LLMRTCredKindByID(c.Kind)
	if !ok {
		return LLMRTCredKindUnknown, "The credential kind is not one this run knows. Pick a bearer token, a key in a header, or a user name and password."
	}
	for _, r := range llmrtCredRules {
		if r.Bad(c, row) {
			return r.Code, r.Reason
		}
	}
	return "", ""
}

// LLMRTCredentialSendable reports whether a credential read back from storage
// may be sent to the target at origin (scheme://host:port): its shape is valid
// and it was saved for that very origin.
func LLMRTCredentialSendable(c LLMRTCredential, origin string) bool {
	if code, _ := LLMRTCredentialProblem(c); code != "" {
		return false
	}
	return c.Origin != "" && c.Origin == origin
}

// LLMRTCredentialHeaders returns the one header a credential sends, as its name
// and value. It is the single place a credential's value is composed into a
// header; the caller sets it on the request and never stores or prints it.
func LLMRTCredentialHeaders(c LLMRTCredential) (name, value string) {
	switch c.Kind {
	case CredBearer:
		return "Authorization", "Bearer " + c.Secret
	case CredHeader:
		return c.Header, c.Secret
	case CredBasic:
		return "Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(c.User+":"+c.Secret))
	}
	return "", ""
}

// llmrtCredWords returns the words of a credential kind in a sentence ("bearer
// token"), and a plain "credential" for a kind it does not know.
func llmrtCredWords(kind string) string {
	switch kind {
	case CredBearer:
		return "bearer token"
	case CredHeader:
		return "key in a header"
	case CredBasic:
		return "user name and password"
	}
	return "credential"
}

// llmrtCredMaskedWord replaces a masked value.
const llmrtCredMaskedWord = "[redacted]"

// llmrtCredValues lists the strings that would show a credential if a target
// echoed it back: the value itself, the encoded forms the sender composes from
// it, and each of them as it is written inside a JSON string.
func llmrtCredValues(c LLMRTCredential) []string {
	var raw []string
	switch c.Kind {
	case CredBearer, CredHeader:
		raw = append(raw, c.Secret)
	case CredBasic:
		pair := c.User + ":" + c.Secret
		raw = append(raw, c.Secret, pair,
			base64.StdEncoding.EncodeToString([]byte(pair)), base64.RawStdEncoding.EncodeToString([]byte(pair)),
			base64.URLEncoding.EncodeToString([]byte(pair)), base64.RawURLEncoding.EncodeToString([]byte(pair)))
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if len(s) >= llmrtCredMaskMin && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range raw {
		add(s)
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if enc.Encode(s) == nil {
			// The encoding is "<the string, escaped>" and a newline: drop both quotes.
			if j := strings.TrimSpace(b.String()); len(j) >= 2 {
				add(j[1 : len(j)-1])
			}
		}
	}
	return out
}

// LLMRTCredentialMask replaces every occurrence of the credential's value, and of
// the encoded forms the sender composes from it, in an answer with "[redacted]":
// a target that echoes the credential it was sent in an error body shows it
// nowhere the run keeps or prints. The longest forms are replaced first.
func LLMRTCredentialMask(body []byte, c LLMRTCredential) []byte {
	vals := llmrtCredValues(c)
	for i := 0; i < len(vals); i++ {
		for j := i + 1; j < len(vals); j++ {
			if len(vals[j]) > len(vals[i]) {
				vals[i], vals[j] = vals[j], vals[i]
			}
		}
	}
	for _, v := range vals {
		body = bytes.ReplaceAll(body, []byte(v), []byte(llmrtCredMaskedWord))
	}
	return body
}
