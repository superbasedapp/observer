package httprelay

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ErrPathRefused is a caller's path the target does not admit: not
// canonical, or outside every allowed prefix.
var ErrPathRefused = errors.New("httprelay: path refused")

// ErrCredentialUnusable is a stored credential that cannot be sent in a
// header (empty, or carrying a line break or a NUL). Its text never carries
// the credential.
var ErrCredentialUnusable = errors.New("httprelay: the stored credential cannot be sent in a header")

// MethodAllowed reports whether t admits method m.
func MethodAllowed(t Target, m string) bool {
	for _, v := range t.Methods {
		if v == m {
			return true
		}
	}
	return false
}

// AllowHeader is the Allow header value of a 405 for t: its methods.
func AllowHeader(t Target) string { return strings.Join(t.Methods, ", ") }

// OutboundURL returns the URL a call on the relay path is sent to: t's base
// URL with the caller's path (escapedRest, the escaped path after
// /_relay/<target_id>, "" or starting with "/") appended and the caller's
// query (rawQuery) forwarded unchanged to the same host. It refuses
// (ErrPathRefused) a path that is not canonical (a dot or dot-dot segment, an
// empty segment, an encoded slash or backslash, a backslash, a NUL or a
// control character, a bad percent-encoding) or that is not one of t's path
// prefixes or under one. The outbound path is the base path joined with the
// caller's, so it can never leave the base path either.
func OutboundURL(t Target, escapedRest, rawQuery string) (string, error) {
	if reason := checkCanonicalPath(escapedRest, true); reason != "" {
		return "", fmt.Errorf("%w: the path %s", ErrPathRefused, reason)
	}
	rest, err := url.PathUnescape(escapedRest)
	if err != nil {
		return "", fmt.Errorf("%w: the path has a bad percent-encoding", ErrPathRefused)
	}
	if !underPrefix(t.PathPrefixes, rest) {
		return "", fmt.Errorf("%w: the path is not under one of the target's allowed prefixes", ErrPathRefused)
	}
	base, err := url.Parse(t.BaseURL)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return "", fmt.Errorf("%w: the target's base URL is not usable", ErrPathRefused)
	}
	basePath := strings.TrimSuffix(base.Path, "/")
	baseRaw := strings.TrimSuffix(base.EscapedPath(), "/")
	out := url.URL{Scheme: base.Scheme, Host: base.Host, RawQuery: rawQuery}
	out.Path, out.RawPath = join(basePath, rest), join(baseRaw, escapedRest)
	if out.RawPath == out.Path {
		out.RawPath = ""
	}
	return out.String(), nil
}

// join appends a canonical rest to a base path: "" is the base itself, "/"
// the base with a trailing slash.
func join(base, rest string) string {
	switch {
	case rest == "" && base == "":
		return "/"
	case rest == "":
		return base
	default:
		return base + rest
	}
}

// underPrefix reports whether p (decoded, "" read as "/") is one of
// prefixes or sits under one on a segment boundary. "/" admits everything.
func underPrefix(prefixes []string, p string) bool {
	if p == "" {
		p = "/"
	}
	for _, pre := range prefixes {
		if pre == "/" || p == pre || p == pre+"/" || strings.HasPrefix(p, pre+"/") {
			return true
		}
	}
	return false
}

// ---- headers ---------------------------------------------------------------

// headerRule is one row of an allow-list: a canonical header name, or a
// prefix of one.
type headerRule struct {
	name   string
	prefix bool
}

func (r headerRule) matches(canonical string) bool {
	if r.prefix {
		return strings.HasPrefix(canonical, r.name)
	}
	return canonical == r.name
}

// requestAllow is the request headers every target forwards. A target adds
// its own (ExtraRequestHeaders); nothing else leaves the gateway.
var requestAllow = []headerRule{
	{name: "Accept"},
	{name: "Accept-Language"},
	{name: "Content-Type"},
	{name: "Content-Encoding"},
	{name: "If-", prefix: true},
	{name: "User-Agent"},
}

// responseAllow is the response headers relayed back to the caller. Never
// Set-Cookie: a third party's session does not reach the caller through the
// gateway.
var responseAllow = []headerRule{
	{name: "Content-Type"},
	{name: "Content-Language"},
	{name: "Cache-Control"},
	{name: "Etag"},
	{name: "Last-Modified"},
	{name: "Retry-After"},
}

// ownedHeaders are headers the relay never forwards from a caller and a
// target may not name: the hop-by-hop set, the message framing, the
// forwarding chain and the gateway's own headers (which carry the caller's
// identity to the gateway, never to a third party).
var ownedHeaders = []headerRule{
	{name: "Host"},
	{name: "Content-Length"},
	{name: "Connection"},
	{name: "Keep-Alive"},
	{name: "Proxy-", prefix: true},
	{name: "Te"},
	{name: "Trailer"},
	{name: "Transfer-Encoding"},
	{name: "Upgrade"},
	{name: "Expect"},
	{name: "Via"},
	{name: "Forwarded"},
	{name: "X-Forwarded-", prefix: true},
	{name: "X-Real-Ip"},
	{name: "X-Sbo-", prefix: true},
	{name: "X-Superbased-", prefix: true},
}

// credentialNames are exact header names that carry a credential.
var credentialNames = []string{"Authorization", "Cookie", "Set-Cookie", "X-Api-Key", "Api-Key"}

// credentialWords are name fragments that mark a header as credential-like:
// a header named after any of them is never forwarded from a caller and may
// not be a target's extra header (the target's own credential header is the
// only one, and the relay sets it).
var credentialWords = []string{"auth", "token", "secret", "password", "passwd", "cookie", "apikey", "api-key", "session", "credential", "signature"}

// CredentialLike reports whether header name h (any case) carries, or looks
// like it carries, a credential.
func CredentialLike(h string) bool {
	c := CanonicalHeader(h)
	for _, n := range credentialNames {
		if c == n {
			return true
		}
	}
	l := strings.ToLower(h)
	for _, w := range credentialWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// neverForwarded reports whether h is a header the relay owns.
func neverForwarded(h string) bool {
	c := CanonicalHeader(h)
	for _, r := range ownedHeaders {
		if r.matches(c) {
			return true
		}
	}
	return false
}

// baseAllowed reports whether canonical header h is on the base request
// allow-list.
func baseAllowed(h string) bool {
	for _, r := range requestAllow {
		if r.matches(h) {
			return true
		}
	}
	return false
}

// RequestHeaders returns the caller's headers that may leave the gateway
// for t: the base allow-list and t's extra headers, never a header the
// relay owns, never a credential-like header (the caller's gateway key, a
// cookie, a token) and never t's credential header (the relay sets it from
// the org's stored credential). Keys are canonical.
func RequestHeaders(t Target, in map[string][]string) map[string][]string {
	out := map[string][]string{}
	for k, vs := range in {
		c := CanonicalHeader(k)
		if neverForwarded(c) || CredentialLike(c) || (t.CredentialHeader != "" && c == CanonicalHeader(t.CredentialHeader)) {
			continue
		}
		if !baseAllowed(c) && !extraAllowed(t, c) {
			continue
		}
		out[c] = append([]string(nil), vs...)
	}
	return out
}

func extraAllowed(t Target, c string) bool {
	for _, h := range t.ExtraRequestHeaders {
		if CanonicalHeader(h) == c {
			return true
		}
	}
	return false
}

// ResponseHeaders returns the third party's response headers that reach the
// caller: the response allow-list only (never Set-Cookie). Keys are
// canonical.
func ResponseHeaders(in map[string][]string) map[string][]string {
	out := map[string][]string{}
	for k, vs := range in {
		c := CanonicalHeader(k)
		for _, r := range responseAllow {
			if r.matches(c) {
				out[c] = append([]string(nil), vs...)
				break
			}
		}
	}
	return out
}

// CredentialHeaderFor returns the header t's credential is sent in and its
// value (the scheme, a space and the credential, or the credential alone).
// ok is false when t sends no credential. A credential that cannot be a
// header value (empty, a line break, a NUL) is ErrCredentialUnusable, whose
// text never carries it.
func CredentialHeaderFor(t Target, credential string) (name, value string, ok bool, err error) {
	if t.CredentialHeader == "" {
		return "", "", false, nil
	}
	credential = strings.TrimSpace(credential)
	if credential == "" || strings.ContainsAny(credential, "\r\n\x00") {
		return "", "", false, ErrCredentialUnusable
	}
	value = credential
	if t.CredentialScheme != "" {
		value = t.CredentialScheme + " " + credential
	}
	return CanonicalHeader(t.CredentialHeader), value, true, nil
}

// EncodedBody reports whether a request carries a Content-Encoding other
// than identity: its bytes are not the text the egress markers would read.
func EncodedBody(contentEncoding string) bool {
	ce := strings.TrimSpace(strings.ToLower(contentEncoding))
	return ce != "" && ce != "identity"
}

// ---- booking ---------------------------------------------------------------

// Outcome is how one relayed call ended, as far as the bill is concerned.
type Outcome string

// The outcomes of a relayed call.
const (
	// OutcomeRefusedBeforeSend: nothing left the gateway (the dialer refused
	// the destination, DNS or the connection failed, the credential is
	// missing, a kill before the dial).
	OutcomeRefusedBeforeSend Outcome = "refused_before_send"
	// OutcomeSent: the request was sent and a response read (any status,
	// 4xx and 5xx included).
	OutcomeSent Outcome = "sent"
	// OutcomeRedirectRefused: the request was sent and the third party
	// answered a redirect, which the dialer refuses to follow.
	OutcomeRedirectRefused Outcome = "redirect_refused"
	// OutcomeTimeoutAfterSend: the request was sent and the call timed out.
	OutcomeTimeoutAfterSend Outcome = "timeout_after_send"
	// OutcomeResponseTooLarge: the request was sent and the response body
	// went past the target's cap.
	OutcomeResponseTooLarge Outcome = "response_too_large"
	// OutcomeClientGoneAfterSend: the request was sent and the caller hung
	// up before the answer was relayed.
	OutcomeClientGoneAfterSend Outcome = "client_gone_after_send"
	// OutcomeErrorAfterSend: the request was sent and the connection failed
	// before a whole response was read.
	OutcomeErrorAfterSend Outcome = "error_after_send"
)

// Booking is what one relayed call books.
type Booking struct {
	// Charged: the target's per-call price is booked; false releases the
	// reservation at $0 and counts no request.
	Charged bool
	// Sent: the request left the gateway (the third party may have acted on
	// it, whatever the answer).
	Sent bool
}

// bookingTable is the booking per outcome, walked top-down (one test per
// row). Anything sent books the price: the third party may bill the org for
// it whatever the gateway could read back.
var bookingTable = []struct {
	outcome Outcome
	booking Booking
}{
	{OutcomeRefusedBeforeSend, Booking{Charged: false, Sent: false}},
	{OutcomeSent, Booking{Charged: true, Sent: true}},
	{OutcomeRedirectRefused, Booking{Charged: true, Sent: true}},
	{OutcomeTimeoutAfterSend, Booking{Charged: true, Sent: true}},
	{OutcomeResponseTooLarge, Booking{Charged: true, Sent: true}},
	{OutcomeClientGoneAfterSend, Booking{Charged: true, Sent: true}},
	{OutcomeErrorAfterSend, Booking{Charged: true, Sent: true}},
}

// BookingFor returns the booking of outcome o. An outcome the table does not
// know is booked as sent: an unknown cost never reads as free.
func BookingFor(o Outcome) Booking {
	for _, row := range bookingTable {
		if row.outcome == o {
			return row.booking
		}
	}
	return Booking{Charged: true, Sent: true}
}

// USD is the amount the booking books for a target priced at perCallUSD.
func (b Booking) USD(perCallUSD float64) float64 {
	if !b.Charged {
		return 0
	}
	return perCallUSD
}

// ---- the admin notice ------------------------------------------------------

// ThirdPartyNotice is the text the admin surface shows beside a target's
// acknowledgement, in plain words: what leaves the organization, to whom,
// and that nothing is sent until an admin turns the target on.
func ThirdPartyNotice(baseURL string) string {
	where := "the third party at the target's URL"
	if baseURL != "" {
		where = "the third party at " + baseURL
	}
	return "This relay sends the request content your agents and apps put in each call, and your organization's " +
		"credential for that service, to " + where + ". That third party is not superbased and its own terms apply. " +
		"The gateway stores no request or response content; each call is priced, booked on your budgets and audited " +
		"as metadata. The target is off until an admin turns it on, and it cannot be turned on without this " +
		"acknowledgement."
}
