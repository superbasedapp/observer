package seccloudapi

import (
	"context"
	"crypto/sha1" //nolint:gosec // OVHcloud's request signature is defined as SHA-1 ("$1$"); it signs, it does not protect a secret at rest.
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/seccloud"
)

// Request is one GET the checker asks for. Header holds the sign-in, so the
// Fetcher never logs, prints or returns it.
type Request struct {
	URL    string
	Header map[string]string
}

// Response is the answer: the status, the body, and the one response header
// a list reads (OVHcloud's X-Pagination-Cursor-Next).
type Response struct {
	Status int
	Body   []byte
	Next   string
}

// Fetcher does a GET. An error is a transport failure (the provider could
// not be reached); any HTTP answer is a Response.
type Fetcher interface {
	Get(ctx context.Context, req Request) (Response, error)
}

// API is one provider API origin the checker reads: the hosts the network
// seam allows (internal/seccloudapinet holds the same list and refuses any
// other).
type API struct {
	// Origin is scheme and host; Prefix the version path.
	Origin, Prefix string
}

// apiFor are the provider APIs, from each provider's API reference:
// Hetzner Cloud https://api.hetzner.cloud/v1 (docs.hetzner.cloud),
// Scaleway https://api.scaleway.com (www.scaleway.com/en/developers/api),
// OVHcloud https://api.<region>.ovhcloud.com/1.0 (go-ovh's endpoint table:
// ovh-eu, ovh-ca, ovh-us).
var apiFor = map[seccloud.Provider]API{
	seccloud.Hetzner:  {Origin: "https://api.hetzner.cloud", Prefix: "/v1"},
	seccloud.Scaleway: {Origin: "https://api.scaleway.com"},
}

var ovhAPIs = map[string]API{
	"ovh-eu": {Origin: "https://api.eu.ovhcloud.com", Prefix: "/1.0"},
	"ovh-ca": {Origin: "https://api.ca.ovhcloud.com", Prefix: "/1.0"},
	"ovh-us": {Origin: "https://api.us.ovhcloud.com", Prefix: "/1.0"},
}

// Hosts are every host the checker reads, for the network seam's own list
// (pinned equal by a test there).
func Hosts() []string {
	out := []string{}
	for _, a := range apiFor {
		out = append(out, strings.TrimPrefix(a.Origin, "https://"))
	}
	for _, a := range ovhAPIs {
		out = append(out, strings.TrimPrefix(a.Origin, "https://"))
	}
	return out
}

// errKind is why a read failed, in the order a run's reason prefers.
type errKind int

const (
	errUnreachable errKind = iota + 1
	errSignIn
	errDenied
	errProvider
	errAnswer
	errWrongAccount
)

// readErr is a failed read: its kind and what was read. It never holds a
// header or a body.
type readErr struct {
	kind   errKind
	what   string
	status int
}

func (e *readErr) Error() string {
	switch e.kind {
	case errUnreachable:
		return e.what + ": the provider could not be reached"
	case errSignIn:
		return e.what + ": the sign-in was refused (401)"
	case errDenied:
		return e.what + ": the key may not read this (403)"
	case errWrongAccount:
		return e.what + ": the key signs in to another account"
	case errAnswer:
		return e.what + ": the answer could not be read"
	}
	return fmt.Sprintf("%s: the provider answered %d", e.what, e.status)
}

func kindOf(err error) errKind {
	var re *readErr
	if errors.As(err, &re) {
		return re.kind
	}
	return errProvider
}

// maxPages bounds one list's pages: a list that never ends is a failed
// read (not checked), never a short one.
const maxPages = 2000

// client signs and sends the checker's reads for one account.
type client struct {
	f    Fetcher
	cred Credential
	api  API
	now  func() time.Time
	// OVHcloud: the difference between the API's clock and this one.
	ovhDelta int64
	ovhTimed bool
}

func newClient(f Fetcher, a seccloud.Account, cred Credential, now func() time.Time) (*client, error) {
	api, ok := apiFor[a.Provider]
	if a.Provider == seccloud.OVH {
		api, ok = ovhAPIs[cred.endpoint]
	}
	if !ok {
		return nil, seccloud.ErrUnknownProvider
	}
	if a.Endpoint != "" {
		// A local stand-in serves the same paths (registration took only a
		// loopback address).
		api.Origin = strings.TrimSuffix(a.Endpoint, "/")
	}
	return &client{f: f, cred: cred, api: api, now: now}, nil
}

// get reads path (with its query) into out. A /v2/ path on OVHcloud is the
// API's second version on the same host.
func (c *client) get(ctx context.Context, path string, out any) (string, error) {
	u := c.api.Origin + c.api.Prefix + path
	if strings.HasPrefix(path, "/v2/") {
		u = c.api.Origin + path
	}
	h, err := c.sign(ctx, u)
	if err != nil {
		return "", err
	}
	what := redactQuery(path)
	resp, err := c.f.Get(ctx, Request{URL: u, Header: h})
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", &readErr{kind: errUnreachable, what: what}
	}
	switch {
	case resp.Status == 401:
		return "", &readErr{kind: errSignIn, what: what, status: resp.Status}
	case resp.Status == 403:
		return "", &readErr{kind: errDenied, what: what, status: resp.Status}
	case resp.Status != 200:
		return "", &readErr{kind: errProvider, what: what, status: resp.Status}
	}
	if err := json.Unmarshal(resp.Body, out); err != nil {
		return "", &readErr{kind: errAnswer, what: what}
	}
	return resp.Next, nil
}

// redactQuery keeps a path's shape for words: the path, never its query.
func redactQuery(p string) string {
	if i := strings.IndexByte(p, '?'); i >= 0 {
		return p[:i]
	}
	return p
}

// sign is the request's sign-in headers.
//
//   - Hetzner Cloud: Authorization: Bearer <token> (Hetzner Cloud API
//     reference, "Authentication").
//   - Scaleway: X-Auth-Token: <secret key> (Scaleway API reference,
//     "Authentication").
//   - OVHcloud: X-Ovh-Application, X-Ovh-Consumer, X-Ovh-Timestamp and
//     X-Ovh-Signature = "$1$" + hex(SHA-1(AS+"+"+CK+"+"+METHOD+"+"+URL+"+"+
//     BODY+"+"+TIMESTAMP)), the timestamp taken from the API's own clock
//     (GET /auth/time, unauthenticated) (go-ovh, "Signature").
func (c *client) sign(ctx context.Context, u string) (map[string]string, error) {
	switch c.cred.provider {
	case seccloud.Hetzner:
		return map[string]string{"Authorization": "Bearer " + c.cred.token}, nil
	case seccloud.Scaleway:
		return map[string]string{"X-Auth-Token": c.cred.token}, nil
	case seccloud.OVH:
		if !c.ovhTimed {
			resp, err := c.f.Get(ctx, Request{URL: c.api.Origin + c.api.Prefix + "/auth/time"})
			if err != nil {
				return nil, &readErr{kind: errUnreachable, what: "/auth/time"}
			}
			var t int64
			if resp.Status != 200 || json.Unmarshal(resp.Body, &t) != nil {
				return nil, &readErr{kind: errProvider, what: "/auth/time", status: resp.Status}
			}
			c.ovhDelta, c.ovhTimed = t-c.now().Unix(), true
		}
		ts := strconv.FormatInt(c.now().Unix()+c.ovhDelta, 10)
		return map[string]string{
			"X-Ovh-Application": c.cred.appKey,
			"X-Ovh-Consumer":    c.cred.consumerKey,
			"X-Ovh-Timestamp":   ts,
			"X-Ovh-Signature":   ovhSignature(c.cred.appSecret, c.cred.consumerKey, "GET", u, "", ts),
		}, nil
	}
	return nil, seccloud.ErrUnknownProvider
}

// ovhSignature is OVHcloud's request signature.
func ovhSignature(appSecret, consumerKey, method, fullURL, body, ts string) string {
	h := sha1.Sum([]byte(appSecret + "+" + consumerKey + "+" + method + "+" + fullURL + "+" + body + "+" + ts)) //nolint:gosec // the API's own signature scheme.
	// no-bare-usd:allow (not money: OVHcloud's signature prefix "$1$")
	return "$1$" + hex.EncodeToString(h[:])
}

// esc escapes one path segment taken from an answer.
func esc(s string) string { return url.PathEscape(s) }

func equalFold(a, b string) bool { return a != "" && strings.EqualFold(a, b) }
