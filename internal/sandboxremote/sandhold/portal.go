package sandhold

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// portal.go opens the node's portal signed in (SandHold decision
// 2026-12-01): POST /v1/portal/handoff, sent with the connection this
// machine already has (an org member's DPoP-bound token or the account's
// key), returns a link that signs that member in to the portal once,
// within a minute. Only the link goes to the browser: never the key or a
// token. A node older than the route answers 404, and the portal's plain
// address is all there is (ErrNoPortalHandoff).

// PortalLink is a single-use portal sign-in link the node made.
type PortalLink struct {
	// URL is <node>/app/#/handoff?code=sbh_..., checked to be exactly
	// that shape on the node this client calls.
	URL       string
	ExpiresAt time.Time
}

// ErrNoPortalHandoff marks a node that cannot open its portal signed in:
// it is older than the route, or its portal is off.
var ErrNoPortalHandoff = errors.New("this node cannot open its portal signed in (it is older, or its portal is off)")

// portalCode is the shape of a handoff code.
var portalCode = regexp.MustCompile(`^sbh_[A-Za-z0-9_-]{43}$`)

// portalPage is the shape of a portal page a link may land on. No segment
// starts with a dash, so a help flag given as `observer sandbox open
// --page`'s value (`--page --help`) is never a page (SANDHOLD-CLI-13).
var portalPage = regexp.MustCompile(`^/[A-Za-z0-9_][A-Za-z0-9_-]*(/[A-Za-z0-9_][A-Za-z0-9_-]*)*$`)

// ValidPortalPage reports whether page may be where the portal lands ("" is
// its overview): a path of the portal's own pages, such as /sandboxes.
func ValidPortalPage(page string) bool {
	return page == "" || len(page) <= 200 && portalPage.MatchString(page)
}

// PortalURL is the portal's plain address on node (a sign-in page unless
// the browser is signed in there already), at page when one is given.
func PortalURL(node, page string) string {
	u := strings.TrimRight(node, "/") + "/app/"
	if page != "" && ValidPortalPage(page) {
		u += "#" + page
	}
	return u
}

// PortalHandoff asks the node for a portal sign-in link for this client's
// member. page is where the portal lands ("" for its overview); client is
// what the org's activity calls the tool. A node without the route is
// ErrNoPortalHandoff; any other refusal is the node's own *APIError.
func (c *Client) PortalHandoff(ctx context.Context, page, client string) (PortalLink, error) {
	if !ValidPortalPage(page) {
		return PortalLink{}, fmt.Errorf("%q is not a portal page", Plain(page))
	}
	in := map[string]string{"client": client}
	if page != "" {
		in["next"] = page
	}
	var out struct {
		URL       string    `json:"url"`
		ExpiresAt time.Time `json:"expiresAt"`
	}
	if err := c.Do(ctx, http.MethodPost, "/v1/portal/handoff", in, &out); err != nil {
		var ae *APIError
		if errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusMethodNotAllowed) {
			return PortalLink{}, fmt.Errorf("%w: %s", ErrNoPortalHandoff, c.URL)
		}
		return PortalLink{}, err
	}
	// The browser opens only a link to this node's own portal page with a
	// code of the right shape: a node cannot send it anywhere else.
	prefix := strings.TrimRight(c.URL, "/") + "/app/#/handoff?code="
	code, ok := strings.CutPrefix(out.URL, prefix)
	if !ok || !portalCode.MatchString(code) {
		return PortalLink{}, fmt.Errorf("%s answered with a sign-in link that is not its own portal's; not opening it", c.URL)
	}
	return PortalLink{URL: out.URL, ExpiresAt: out.ExpiresAt}, nil
}
