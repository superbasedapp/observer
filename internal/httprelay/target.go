package httprelay

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Target bounds.
const (
	// DefaultMaxResponseBytes caps a relayed response body when the target
	// names no cap.
	DefaultMaxResponseBytes int64 = 1 << 20
	// MaxResponseBytesCeiling is the largest cap a target may name.
	MaxResponseBytesCeiling int64 = 16 << 20
	// DefaultConnectTimeout bounds one connection attempt.
	DefaultConnectTimeout = 2 * time.Second
	// DefaultTimeout bounds one whole relayed call.
	DefaultTimeout = 30 * time.Second
	// MaxTimeout is the largest total timeout a target may name.
	MaxTimeout = 120 * time.Second
	// MaxPerCallUSD bounds a target's per-call price (a sanity cap: an
	// admin who means more than this per call is mistyping).
	MaxPerCallUSD = 1000.0
	// MaxPathPrefixes bounds a target's allowed path prefixes.
	MaxPathPrefixes = 32
	// MaxPathPrefixLen bounds one path prefix.
	MaxPathPrefixLen = 256
	// MaxExtraHeaders bounds a target's own extra request headers.
	MaxExtraHeaders = 16
	// MaxBaseURLLen bounds a target's base URL.
	MaxBaseURLLen = 2048
	// maxIDLen is the longest target id.
	maxIDLen = 32
	// maxHeaderNameLen bounds a header name a target names.
	maxHeaderNameLen = 64
	// maxSchemeLen bounds a credential scheme.
	maxSchemeLen = 32
)

// ErrInvalidTarget is a target a write may not store. Its wrapped text names
// what is wrong, never a credential (a target holds none).
var ErrInvalidTarget = errors.New("httprelay: invalid target")

// Target is one relay target: the third-party API a caller reaches through
// the gateway's relay path, as an org admin defined it. It never carries a
// credential: CredentialRef is a reference to a sealed secret.
type Target struct {
	// ID is the target's id (the path segment after /_relay/):
	// ^[a-z0-9][a-z0-9-]{0,31}$.
	ID string
	// BaseURL is the https URL every call goes under.
	BaseURL string
	// Methods are the HTTP methods a caller may use, from the closed set
	// GET HEAD POST PUT PATCH DELETE.
	Methods []string
	// PathPrefixes are the canonical paths, relative to BaseURL, a caller's
	// path must be or sit under ("/" admits every path).
	PathPrefixes []string
	// ExtraRequestHeaders are the target's own request headers a caller may
	// send beyond the base allow-list (never a credential header name).
	ExtraRequestHeaders []string
	// CredentialHeader is the header the org's stored credential is sent in
	// ("" sends none). CredentialScheme, when set, prefixes the value
	// ("Bearer" sends "Bearer <credential>").
	CredentialHeader string
	CredentialScheme string
	// PerCallUSD is the price one call books, stated by the admin; zero
	// means free.
	PerCallUSD float64
	// MaxResponseBytes caps the response body (1 to 16 MiB; 0 is the
	// default, 1 MiB).
	MaxResponseBytes int64
	// ConnectTimeout bounds one connection attempt and Timeout the whole
	// call (0 is the default; Timeout at most MaxTimeout).
	ConnectTimeout time.Duration
	Timeout        time.Duration

	// Enabled says whether calls are relayed; a new target is stored off.
	Enabled bool
	// ThirdPartyAck is the admin's acknowledgement that request content and
	// the org's credential go to the third party at BaseURL; a target cannot
	// be enabled without it.
	ThirdPartyAck bool
	// CredentialRef is the sealed credential's reference ("" none). It is a
	// reference, never the credential, and no route returns it.
	CredentialRef string
}

// Usable reports whether calls may be relayed to t: it is enabled and
// acknowledged. A target that is neither is refused, never dialled.
func (t Target) Usable() bool { return t.Enabled && t.ThirdPartyAck }

// methodSet is the closed method vocabulary.
var methodSet = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}

// ValidMethod reports whether m is one of the closed methods (exact case).
func ValidMethod(m string) bool {
	for _, v := range methodSet {
		if v == m {
			return true
		}
	}
	return false
}

// Methods returns a copy of the closed method vocabulary.
func Methods() []string { return append([]string(nil), methodSet...) }

// ValidTargetID reports whether id can name a relay target:
// ^[a-z0-9][a-z0-9-]{0,31}$.
func ValidTargetID(id string) bool {
	if id == "" || len(id) > maxIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		lower := c >= 'a' && c <= 'z'
		digit := c >= '0' && c <= '9'
		if !lower && !digit && (i == 0 || c != '-') {
			return false
		}
	}
	return true
}

// targetRule is one row of targetRules: a check over a target being
// normalized, which returns the reason it is refused ("" passes).
type targetRule struct {
	name  string
	check func(t *Target) string
}

// targetRules validate (and normalize) a target, walked top-down; the first
// refusal wins. Each row has its own test case.
var targetRules = []targetRule{
	{"id", func(t *Target) string {
		if !ValidTargetID(t.ID) {
			return "the id must match ^[a-z0-9][a-z0-9-]{0,31}$"
		}
		return ""
	}},
	{"base_url", checkBaseURL},
	{"methods", checkMethods},
	{"path_prefixes", checkPrefixes},
	{"credential_header", checkCredentialHeader},
	{"extra_request_headers", checkExtraHeaders},
	{"per_call_usd", func(t *Target) string {
		p := t.PerCallUSD
		if math.IsNaN(p) || math.IsInf(p, 0) || p < 0 || p > MaxPerCallUSD {
			return fmt.Sprintf("the per-call price must be between 0 and %g US dollars (0 means free)", MaxPerCallUSD)
		}
		return ""
	}},
	{"max_response_bytes", func(t *Target) string {
		if t.MaxResponseBytes == 0 {
			t.MaxResponseBytes = DefaultMaxResponseBytes
		}
		if t.MaxResponseBytes < 1 || t.MaxResponseBytes > MaxResponseBytesCeiling {
			return fmt.Sprintf("the response size cap must be 1 to %d bytes", MaxResponseBytesCeiling)
		}
		return ""
	}},
	{"timeouts", func(t *Target) string {
		if t.Timeout == 0 {
			t.Timeout = DefaultTimeout
		}
		if t.ConnectTimeout == 0 {
			t.ConnectTimeout = min(DefaultConnectTimeout, t.Timeout)
		}
		switch {
		case t.Timeout < 0 || t.Timeout > MaxTimeout:
			return fmt.Sprintf("the total timeout must be at most %s", MaxTimeout)
		case t.ConnectTimeout < 0 || t.ConnectTimeout > t.Timeout:
			return "the connect timeout must be positive and at most the total timeout"
		}
		return ""
	}},
}

// ValidateTarget checks t and returns it normalized (defaults filled,
// methods and header names deduplicated and canonical, the base URL without
// a trailing slash). The error wraps ErrInvalidTarget and names the field.
func ValidateTarget(t Target) (Target, error) {
	out := t
	out.Methods = append([]string(nil), t.Methods...)
	out.PathPrefixes = append([]string(nil), t.PathPrefixes...)
	out.ExtraRequestHeaders = append([]string(nil), t.ExtraRequestHeaders...)
	for _, rule := range targetRules {
		if reason := rule.check(&out); reason != "" {
			return Target{}, fmt.Errorf("%w: %s: %s", ErrInvalidTarget, rule.name, reason)
		}
	}
	return out, nil
}

// checkBaseURL is the base URL rule: https, a host, no userinfo, query or
// fragment, a valid port, and no IP literal that is not a public address.
// A host name is resolved and checked by the dialer at every call.
func checkBaseURL(t *Target) string {
	raw := strings.TrimSpace(t.BaseURL)
	if raw == "" || len(raw) > MaxBaseURLLen {
		return fmt.Sprintf("the base URL is required and at most %d characters", MaxBaseURLLen)
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return "the base URL does not parse"
	case u.Scheme != "https":
		return "the base URL must be https"
	case u.Opaque != "" || u.Host == "" || u.Hostname() == "":
		return "the base URL must name a host"
	case u.User != nil:
		return "the base URL may not carry a user name or password"
	case u.RawQuery != "" || u.ForceQuery:
		return "the base URL may not carry a query"
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return "the base URL may not carry a fragment"
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "the base URL's port must be 1 to 65535"
		}
	}
	if addr, err := netip.ParseAddr(strings.Trim(u.Hostname(), "[]")); err == nil && !PublicAddr(addr) {
		return "the base URL's address is not a public address; name a public host"
	}
	if reason := checkCanonicalPath(u.EscapedPath(), true); reason != "" {
		return "the base URL's path " + reason
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawPath = strings.TrimSuffix(u.RawPath, "/")
	t.BaseURL = u.String()
	return ""
}

// PublicAddr reports whether a is a public unicast address: not loopback,
// private, link-local, multicast, unspecified, the cloud metadata range
// (inside link-local) or another reserved block. The dialer applies the
// same classes at every dial; this is the write-time check of an IP literal.
func PublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() ||
		a.IsLinkLocalUnicast() || a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range reservedPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// reservedPrefixes are non-public blocks netip does not classify itself:
// carrier-grade NAT, the benchmarking and documentation ranges, IPv4
// "this network" and reserved, NAT64 and the IPv6 documentation range.
var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// checkMethods requires at least one method, every one from the closed set,
// and drops duplicates.
func checkMethods(t *Target) string {
	if len(t.Methods) == 0 {
		return "name at least one method from " + strings.Join(methodSet, " ")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(t.Methods))
	for _, m := range t.Methods {
		if !ValidMethod(m) {
			return "a method must be one of " + strings.Join(methodSet, " ")
		}
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	t.Methods = out
	return ""
}

// checkPrefixes requires 1 to MaxPathPrefixes canonical prefixes and drops
// duplicates.
func checkPrefixes(t *Target) string {
	if len(t.PathPrefixes) == 0 || len(t.PathPrefixes) > MaxPathPrefixes {
		return fmt.Sprintf("name 1 to %d path prefixes (\"/\" admits every path)", MaxPathPrefixes)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(t.PathPrefixes))
	for _, p := range t.PathPrefixes {
		if len(p) > MaxPathPrefixLen {
			return fmt.Sprintf("a path prefix is at most %d characters", MaxPathPrefixLen)
		}
		if strings.ContainsAny(p, "?#%\\") {
			return "a path prefix may not contain ? # % or a backslash"
		}
		if reason := checkCanonicalPath(p, false); reason != "" {
			return "a path prefix " + reason
		}
		if !strings.HasPrefix(p, "/") || (p != "/" && strings.HasSuffix(p, "/")) {
			return "a path prefix starts with / and does not end with one (except \"/\" itself)"
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	t.PathPrefixes = out
	return ""
}

// checkCanonicalPath refuses a path that is not canonical: a dot or dot-dot
// segment, an empty segment, a backslash, an encoded slash or backslash, a
// NUL or a control character. emptyOK admits "" (a base URL with no path).
// A trailing slash is allowed.
func checkCanonicalPath(p string, emptyOK bool) string {
	if p == "" {
		if emptyOK {
			return ""
		}
		return "is empty"
	}
	if !strings.HasPrefix(p, "/") {
		return "must start with /"
	}
	l := strings.ToLower(p)
	if strings.Contains(l, "%2f") || strings.Contains(l, "%5c") || strings.Contains(l, "%00") || strings.Contains(p, `\`) {
		return "may not contain an encoded slash, an encoded backslash, a backslash or a NUL"
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return "may not contain a control character"
		}
	}
	if p == "/" {
		return ""
	}
	body := strings.TrimSuffix(p[1:], "/")
	for _, seg := range strings.Split(body, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "must be canonical (no empty, . or .. segment)"
		}
		if dec, err := url.PathUnescape(seg); err != nil || dec == "." || dec == ".." {
			return "must be canonical (no empty, . or .. segment, valid percent-encoding)"
		}
	}
	return ""
}

// checkCredentialHeader: "" (no credential is sent) or a header name that is
// a token and not one the relay owns or a hop-by-hop header; a scheme only
// with a header, letters, digits and '-' only.
func checkCredentialHeader(t *Target) string {
	t.CredentialHeader = strings.TrimSpace(t.CredentialHeader)
	t.CredentialScheme = strings.TrimSpace(t.CredentialScheme)
	if t.CredentialHeader == "" {
		if t.CredentialScheme != "" {
			return "a credential scheme needs a credential header"
		}
		return ""
	}
	if !validHeaderName(t.CredentialHeader) {
		return "the credential header must be a header name of letters, digits and -"
	}
	if neverForwarded(t.CredentialHeader) {
		return "the credential header may not be a header the relay owns (" + t.CredentialHeader + ")"
	}
	t.CredentialHeader = CanonicalHeader(t.CredentialHeader)
	if s := t.CredentialScheme; s != "" {
		if len(s) > maxSchemeLen {
			return fmt.Sprintf("the credential scheme is at most %d characters", maxSchemeLen)
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "the credential scheme is letters, digits and - only"
			}
		}
	}
	return ""
}

// checkExtraHeaders: at most MaxExtraHeaders names, each a token, never a
// credential header name, never one the relay owns, never the target's own
// credential header; canonical and deduplicated.
func checkExtraHeaders(t *Target) string {
	if len(t.ExtraRequestHeaders) > MaxExtraHeaders {
		return fmt.Sprintf("at most %d extra request headers", MaxExtraHeaders)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(t.ExtraRequestHeaders))
	for _, h := range t.ExtraRequestHeaders {
		h = strings.TrimSpace(h)
		if !validHeaderName(h) {
			return "an extra request header must be a header name of letters, digits and -"
		}
		c := CanonicalHeader(h)
		switch {
		case CredentialLike(c):
			return "an extra request header may not be a credential header (" + c + ")"
		case neverForwarded(c):
			return "an extra request header may not be a header the relay owns (" + c + ")"
		case t.CredentialHeader != "" && strings.EqualFold(c, t.CredentialHeader):
			return "an extra request header may not be the target's credential header"
		case baseAllowed(c):
			continue // already forwarded by the base allow-list
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	t.ExtraRequestHeaders = out
	return ""
}

// validHeaderName reports whether s is a header name this package accepts:
// 1 to 64 characters of letters, digits and '-', starting with a letter.
func validHeaderName(s string) bool {
	if s == "" || len(s) > maxHeaderNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !letter && !(i > 0 && (c >= '0' && c <= '9' || c == '-')) {
			return false
		}
	}
	return true
}

// CanonicalHeader returns s in canonical MIME header form ("x-api-key" is
// "X-Api-Key"), as net/http keys a header map, without importing it.
func CanonicalHeader(s string) string {
	b := []byte(strings.ToLower(s))
	upper := true
	for i, c := range b {
		if upper && c >= 'a' && c <= 'z' {
			b[i] = c - ('a' - 'A')
		}
		upper = c == '-'
	}
	return string(b)
}

// ---- the stored body -------------------------------------------------------

// Body is a target's configuration as gw_relay_target.body stores it (the
// columns hold the id, base URL, price, state and credential reference).
type Body struct {
	Methods             []string `json:"methods"`
	PathPrefixes        []string `json:"path_prefixes"`
	ExtraRequestHeaders []string `json:"extra_request_headers,omitempty"`
	CredentialHeader    string   `json:"credential_header,omitempty"`
	CredentialScheme    string   `json:"credential_scheme,omitempty"`
	ConnectTimeoutMS    int64    `json:"connect_timeout_ms"`
	TimeoutMS           int64    `json:"timeout_ms"`
	MaxResponseBytes    int64    `json:"max_response_bytes"`
}

// EncodeBody returns t's body JSON.
func EncodeBody(t Target) ([]byte, error) {
	b, err := json.Marshal(Body{
		Methods: t.Methods, PathPrefixes: t.PathPrefixes, ExtraRequestHeaders: t.ExtraRequestHeaders,
		CredentialHeader: t.CredentialHeader, CredentialScheme: t.CredentialScheme,
		ConnectTimeoutMS: t.ConnectTimeout.Milliseconds(), TimeoutMS: t.Timeout.Milliseconds(),
		MaxResponseBytes: t.MaxResponseBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("httprelay.EncodeBody: %w", err)
	}
	return b, nil
}

// DecodeBody fills t's body fields from raw.
func DecodeBody(raw []byte, t *Target) error {
	var b Body
	if err := json.Unmarshal(raw, &b); err != nil {
		return fmt.Errorf("httprelay.DecodeBody: %w", err)
	}
	t.Methods, t.PathPrefixes, t.ExtraRequestHeaders = b.Methods, b.PathPrefixes, b.ExtraRequestHeaders
	t.CredentialHeader, t.CredentialScheme = b.CredentialHeader, b.CredentialScheme
	t.ConnectTimeout = time.Duration(b.ConnectTimeoutMS) * time.Millisecond
	t.Timeout = time.Duration(b.TimeoutMS) * time.Millisecond
	t.MaxResponseBytes = b.MaxResponseBytes
	return nil
}
