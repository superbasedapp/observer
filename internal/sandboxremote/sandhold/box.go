package sandhold

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// box.go is the SandHold row's wire client: sandboxremote.Client over one
// node and one API key, the hosted core's only seam to the node (create,
// get, delete, files, exec and the terminal). It never prints the key, sends
// it only to the node it was given for, over https (http for this machine
// only), and follows no redirect with it; every word the node sends is
// stripped of control characters before anyone sees it, except the raw
// output of the user's own command.

// The bounds of the box calls (variables so tests shorten them).
var (
	// createWait bounds a create: the node answers once the sandbox's
	// command service answers, a cold start included.
	createWait = 3 * time.Minute
	// callWait bounds a small JSON call (get, list, delete).
	callWait = time.Minute
	// fileWait bounds one file upload or download.
	fileWait = 5 * time.Minute
	// deleteTries bounds the deletes of a box the node gave less than asked.
	deleteTries = 3
	// fullRetryMax bounds the one wait a full node's Retry-After asks for
	// before the create is tried again; a longer ask is not waited out.
	fullRetryMax = 2 * time.Minute
	// fullWait waits out a full node's Retry-After (tests replace it).
	fullWait = sleepCtx
)

// maxUploadFile is the most one PUT carries (the node's own limit is
// 100 MiB; a tar batch stays under it).
const maxUploadFile = 64 << 20

// MetadataLabel is the create metadata key the run id is sent under.
const MetadataLabel = sandboxremote.LabelKey

// Box is the wire client of one node.
type Box struct {
	api *Client
	// tar caches, per sandbox, whether the box has tar (a batch upload).
	tar sync.Map
	// noPipe caches, per sandbox, a refusal of the terminal's pipe mode
	// (a Shared sandbox has none).
	noPipe sync.Map
	// asked holds, per sandbox, the host list it was made with (a create
	// with a list, or RecheckNetwork): Extend reads the box back against it.
	asked sync.Map
}

// NewBox returns the wire client of node (normalised by NodeURL) with key.
// The HTTP client has no overall timeout, since an exec stream and a
// terminal run as long as their command; every call is bounded by its
// context.
func NewBox(node, key string) (*Box, error) {
	u, err := NodeURL(node)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("sandhold: no API key for " + u)
	}
	return &Box{api: &Client{URL: u, Key: key, HTTP: streamHTTPClient()}}, nil
}

// streamHTTPClient follows no redirect and has no overall timeout.
func streamHTTPClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// API is the box's plain API client, with the same node and credential.
func (b *Box) API() *Client { return b.api }

// String names the client without its key.
func (b *Box) String() string { return "sandhold box client for " + b.api.URL }

var _ sandboxremote.Client = (*Box)(nil)

// netWords are the node network words a box of each tier may carry: none
// and proxy_only block the box's own egress (the relay carries the model
// proxy), so only none will do; on internet any answer is accepted and said.
var netWords = map[vocab.Tier][]string{
	vocab.TierNone:      {NetworkNone},
	vocab.TierProxyOnly: {NetworkNone},
	vocab.TierInternet:  {NetworkNone, NetworkLimited, NetworkOpen},
}

// createRequest maps a box spec onto the node's create.
func createRequest(spec sandboxremote.BoxSpec) (CreateRequest, error) {
	req := CreateRequest{Template: spec.Template, TimeoutSeconds: spec.TimeoutSeconds, Env: spec.Env, Metadata: spec.Labels}
	if spec.Isolation != "" {
		w, ok := TierForClass(spec.Isolation)
		if !ok {
			return CreateRequest{}, fmt.Errorf("sandhold: no SandHold isolation gives class %s", spec.Isolation)
		}
		req.Isolation = w
	}
	if _, ok := netWords[spec.Tier]; !ok {
		return CreateRequest{}, fmt.Errorf("sandhold: no network tier %q on a SandHold node (none, proxy_only or internet)", spec.Tier)
	}
	// One network builder for every route. A host list in force (the
	// developer's own, the organization's, or both narrowed together on the
	// internet tier, IP-5; the gateway model route's host added on any tier
	// with egress) asks for exactly that list. Otherwise the internet tier
	// lets the box reach out but asks for no more than the setup gives: a
	// named template's network (its allow list) stands, since a create's own
	// network wins over the template's on the node, and a starter account is
	// refused an open network outright. Only with no template does the tier
	// ask for an open one. none and proxy_only ask nothing: the node's
	// network none is checked after the create (checkGot).
	switch {
	case spec.AllowHostsSet:
		if spec.Tier == vocab.TierNone {
			return CreateRequest{}, errors.New("sandhold: the none network tier allows no host, so a host list cannot be asked for")
		}
		// SandHold reads an empty allow list as no list at all, so an empty
		// one is refused here (the row's launch policy refuses it first,
		// naming the none tier).
		if len(spec.AllowHosts) == 0 {
			return CreateRequest{}, errors.New("sandhold: an empty host list cannot be asked of a SandHold node (the node reads it as no list); use the none tier")
		}
		for _, h := range spec.AllowHosts {
			if !ValidHostEntry(h) {
				return CreateRequest{}, fmt.Errorf("sandhold: %q is not a host the network allow list can carry", PlainLine(h))
			}
		}
		// A box that holds a bound credential is always asked strictly: a
		// node that cannot enforce the list refuses instead of opening the
		// network (contract sandbox-create-open-strict).
		req.Network = &CreateNetwork{Allow: slices.Clone(spec.AllowHosts), Strict: spec.StrictNetwork || len(spec.Credentials) > 0}
	case spec.Tier != vocab.TierInternet:
	case spec.Template == "":
		req.Network = &CreateNetwork{Open: true, Strict: spec.StrictNetwork}
	}
	if len(spec.Credentials) > 0 && !spec.AllowHostsSet {
		return CreateRequest{}, errors.New("sandhold: a bound credential needs the sandbox's network allow list to name its hosts")
	}
	creds, err := createCredentials(spec.Credentials, spec.AllowHosts)
	if err != nil {
		return CreateRequest{}, err
	}
	req.Credentials = creds
	return req, nil
}

// checkGot refuses a box the node says got less than the spec asked: an
// isolation below the class asked for (or none reported when one was
// asked), or a network more open than the tier allows (or none reported).
// It never claims more than the node said.
func checkGot(spec sandboxremote.BoxSpec, sb Sandbox) error {
	if spec.Isolation != "" {
		got, ok := ClassForTier(sb.Isolation)
		switch {
		case !ok:
			return fmt.Errorf("the node did not say which isolation sandbox %s got (asked for %s)", sb.ID, TierTitle(classTier[spec.Isolation]))
		case got.Rank() < spec.Isolation.Rank():
			return fmt.Errorf("the node gave sandbox %s %s isolation, below the %s asked for", sb.ID, TierTitle(sb.Isolation), TierTitle(classTier[spec.Isolation]))
		}
	}
	if spec.AllowHostsSet {
		if err := checkGotHosts(spec, sb); err != nil {
			return err
		}
		return checkCredentials(spec.Credentials, sb)
	}
	if len(spec.Credentials) > 0 {
		return fmt.Errorf("bound credentials were asked for sandbox %s with no host list", sb.ID)
	}
	allowed := netWords[spec.Tier]
	for _, w := range allowed {
		if strings.EqualFold(sb.Network, w) {
			return nil
		}
	}
	if sb.Network == "" {
		return fmt.Errorf("the node did not say which network sandbox %s got (the %s tier needs network none)", sb.ID, spec.Tier)
	}
	return fmt.Errorf("the node gave sandbox %s network %s, more open than the %s tier allows (network none)", sb.ID, sb.Network, spec.Tier)
}

// checkGotHosts is checkGot's rule for a box asked for a host list, on
// any tier: a limited network whose allow list, when the answer carries
// one, names no host beyond the list; or network none, which reaches
// nothing, except for a box holding a bound credential, whose host it
// must reach. open, an unknown word or no word is refused. The report's
// read-back (readBack) checks the same list again.
func checkGotHosts(spec sandboxremote.BoxSpec, sb Sandbox) error {
	switch strings.ToLower(sb.Network) {
	case NetworkLimited:
		if extra := ExtraHosts(sb.Allow, spec.AllowHosts); len(extra) > 0 {
			return fmt.Errorf("the node's allow list for sandbox %s holds %s, beyond the %s asked for", sb.ID, strings.Join(extra, ", "), hostsWords(spec.AllowHosts))
		}
		return nil
	case NetworkNone:
		if len(spec.Credentials) > 0 {
			return fmt.Errorf("the node gave sandbox %s network none, not the limited network with the allow list asked for", sb.ID)
		}
		return nil
	case NetworkOpen:
		return fmt.Errorf("the node gave sandbox %s an open network, but it was asked for %s", sb.ID, hostsWords(spec.AllowHosts))
	case "":
		return fmt.Errorf("the node did not say which network sandbox %s got (asked for %s)", sb.ID, hostsWords(spec.AllowHosts))
	}
	return fmt.Errorf("the node gave sandbox %s a network %q this client does not know (asked for %s)", sb.ID, sb.Network, hostsWords(spec.AllowHosts))
}

// info is a sandbox as the hosted core records it.
func info(sb Sandbox) sandboxremote.BoxInfo {
	extra := map[string]string{}
	note := ""
	if sb.NetworkNote != nil {
		note = sb.NetworkNote.Code
	}
	for k, v := range map[string]string{"isolation": sb.Isolation, "network": sb.Network, "runs_on": sb.Where(), "network_note": note} {
		if v != "" {
			extra[k] = v
		}
	}
	for _, c := range sb.Credentials {
		if placeholderShape.MatchString(c.Placeholder) {
			extra[sandboxremote.BoundPlaceholderExtra+c.Name] = c.Placeholder
		}
	}
	return sandboxremote.BoxInfo{
		ID: sb.ID, Running: strings.EqualFold(sb.State, "Running"),
		Extra: extra, Deadline: sb.ExpiresAt, Described: sb.Words(),
	}
}

// createOnce is one bounded create call.
func (b *Box) createOnce(ctx context.Context, req CreateRequest) (Sandbox, error) {
	cctx, cancel := context.WithTimeout(ctx, createWait)
	defer cancel()
	return b.api.CreateSandbox(cctx, req)
}

// nodeFull reports a full node's answer: 503 with a Retry-After in seconds.
func nodeFull(err error) (*APIError, bool) {
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusServiceUnavailable && ae.RetryAfter > 0 {
		return ae, true
	}
	return nil, false
}

func isFull(err error) bool { _, full := nodeFull(err); return full }

// Create starts a sandbox with the isolation and network the spec asks for,
// and refuses (deleting it) a sandbox the node says got less.
func (b *Box) Create(ctx context.Context, spec sandboxremote.BoxSpec) (sandboxremote.BoxInfo, error) {
	req, err := createRequest(spec)
	if err != nil {
		return sandboxremote.BoxInfo{}, err
	}
	// A box from a profile is fitted to it first (box_profile.go): spec's
	// host list becomes the one the box is asked for and checked against.
	fit, err := b.fromProfile(ctx, &spec, &req)
	if err != nil {
		return sandboxremote.BoxInfo{}, err
	}
	sb, err := b.createOnce(ctx, req)
	scrubAPIError(err, spec.Credentials)
	// A full node (503 with Retry-After) is not a refusal: wait what it
	// asks, once, and try again.
	if ae, full := nodeFull(err); full && ae.RetryAfter <= fullRetryMax {
		if serr := fullWait(ctx, ae.RetryAfter); serr != nil {
			return sandboxremote.BoxInfo{}, fmt.Errorf("%w: %w", sandboxremote.ErrFull, err)
		}
		sb, err = b.createOnce(ctx, req)
		scrubAPIError(err, spec.Credentials)
	}
	if err != nil {
		var ae *APIError
		switch {
		case isFull(err):
			return sandboxremote.BoxInfo{}, fmt.Errorf("the node is %w: %w", sandboxremote.ErrFull, err)
		case errors.As(err, &ae) && ae.Status == http.StatusNotFound && spec.Template != "":
			return sandboxremote.BoxInfo{}, fmt.Errorf("%w: %w", sandboxremote.ErrTemplateUnavailable, err)
		case errors.As(err, &ae) && ae.Status == http.StatusPaymentRequired:
			// The account, not the node or the spec: only the person can
			// fix it, in the node's portal, so it is said as such.
			return sandboxremote.BoxInfo{}, fmt.Errorf("the node refused the sandbox: your SandHold account needs attention: %w", err)
		case errors.As(err, &ae) && ae.Status == http.StatusTooManyRequests:
			return sandboxremote.BoxInfo{}, fmt.Errorf("%w: %w", sandboxremote.ErrRateLimited, err)
		case errors.As(err, &ae) && ae.Status >= http.StatusInternalServerError:
			// A server error after the request went out (a full node was
			// handled above): the node may have made the sandbox before it
			// failed, so the create is lost, not refused (the E2B and Vercel
			// rule), and the driver resolves it by label.
			return sandboxremote.BoxInfo{}, fmt.Errorf("%w: %w", sandboxremote.ErrCreateUnknown, err)
		case errors.As(err, &ae), errors.Is(err, ErrNotSent), errors.Is(err, ErrRedirect):
			return sandboxremote.BoxInfo{}, fmt.Errorf("the node refused the sandbox: %w", err)
		}
		// The request went out and no answer came back: the node may have
		// made the sandbox.
		return sandboxremote.BoxInfo{}, fmt.Errorf("%w: %w", sandboxremote.ErrCreateUnknown, err)
	}
	cerr := checkGot(spec, sb)
	if cerr == nil {
		cerr = checkProfileFit(fit, sb)
	}
	if cerr == nil && spec.AllowHostsSet {
		cerr = b.readBack(ctx, spec, sb.ID)
	}
	if cerr != nil {
		var derr error
		for i := 0; i < deleteTries; i++ {
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), callWait)
			derr = b.Delete(dctx, sb.ID)
			cancel()
			if derr == nil || errors.Is(derr, sandboxremote.ErrNotFound) {
				return sandboxremote.BoxInfo{}, fmt.Errorf("%w: %s; the sandbox was deleted", sandboxremote.ErrRefused, cerr.Error())
			}
		}
		// The sandbox still exists: the refusal is also a lost create, so
		// the driver keeps the record and its charge and deletes the box by
		// its label, rather than forgetting a running box.
		return sandboxremote.BoxInfo{}, fmt.Errorf("%w (%w): %s, and it could not be deleted (%s): remove it with `sandhold rm %s` or in the node's portal", sandboxremote.ErrRefused, sandboxremote.ErrCreateUnknown, cerr.Error(), PlainLine(derr.Error()), sb.ID)
	}
	if spec.AllowHostsSet {
		b.RecheckNetwork(sb.ID, spec.AllowHosts)
	}
	out := info(sb)
	out.ProfileNote = fit.note
	if spec.AllowHostsSet {
		// The list the box was asked for and is rechecked against, after
		// the profile's fit (the caller keeps it for every extension).
		out.AskedHosts, out.AskedHostsSet = slices.Clone(spec.AllowHosts), true
	}
	return out, nil
}

// RecheckNetwork records the host list sandbox id was made with, so each
// Extend reads the box back against it (sandboxremote.NetworkRechecker).
func (b *Box) RecheckNetwork(id string, hosts []string) {
	b.asked.Store(id, append([]string{}, hosts...))
}

// readBack reads the box's report and refuses a network more than the host
// list asked for. A report that cannot be read refuses too: with a list in
// force, a box whose hosts are unknown is not used (fail closed).
func (b *Box) readBack(ctx context.Context, spec sandboxremote.BoxSpec, id string) error {
	cctx, cancel := context.WithTimeout(ctx, callWait)
	defer cancel()
	r, err := b.api.SandboxReport(cctx, id)
	if err != nil {
		return fmt.Errorf("the hosts sandbox %s can reach could not be read back from the node (%s), so it is not used", id, PlainLine(err.Error()))
	}
	return checkNetworkReadback(spec.AllowHosts, r, id)
}

var _ sandboxremote.PostureReader = (*Box)(nil)

// Posture reads a running sandbox back from the node (GET /v1/sandboxes/{id}):
// the network word and the isolation tier the node says it applied. The node does
// not report an allow list's hosts, so HostsKnown is false and a limited network
// is not accepted by a rule that needs the hosts. A word the node did not send or
// one Observer does not know reads as not reported, never as a default.
func (b *Box) Posture(ctx context.Context, id string) (sandboxremote.Posture, error) {
	cctx, cancel := context.WithTimeout(ctx, callWait)
	defer cancel()
	sb, err := b.api.GetSandbox(cctx, id)
	if err != nil {
		return sandboxremote.Posture{}, notFound(err)
	}
	p := sandboxremote.Posture{Described: sb.Words()}
	switch strings.ToLower(strings.TrimSpace(sb.Network)) {
	case NetworkNone:
		p.Network = NetworkNone
	case NetworkLimited:
		p.Network = NetworkLimited
	case NetworkOpen:
		p.Network = NetworkOpen
	}
	if c, ok := ClassForTier(sb.Isolation); ok {
		p.Isolation = c
	}
	return p, nil
}

// notFound maps the node's 404 to ErrNotFound.
func notFound(err error) error {
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return fmt.Errorf("%w: %w", sandboxremote.ErrNotFound, err)
	}
	return err
}

// Get reads a sandbox.
func (b *Box) Get(ctx context.Context, id string) (sandboxremote.BoxInfo, error) {
	cctx, cancel := context.WithTimeout(ctx, callWait)
	defer cancel()
	sb, err := b.api.GetSandbox(cctx, id)
	if err != nil {
		return sandboxremote.BoxInfo{}, notFound(err)
	}
	return info(sb), nil
}

// ListByLabel lists the member's sandboxes that carry the label key =
// value, by the node's metadata filter. A node from before the filter
// ignores it and lists every sandbox, none carrying the label: that is
// told apart from "none found" and reported as not supported, so a box is
// never declared gone on a guess.
func (b *Box) ListByLabel(ctx context.Context, key, value string) ([]sandboxremote.BoxInfo, error) {
	cctx, cancel := context.WithTimeout(ctx, callWait)
	defer cancel()
	list, err := b.api.ListSandboxesBy(cctx, key, value)
	if err != nil {
		return nil, err
	}
	out := make([]sandboxremote.BoxInfo, 0, len(list))
	for _, sb := range list {
		if got, ok := sb.Metadata[key]; !ok || got != value {
			return nil, fmt.Errorf("%w: this node listed a sandbox without the label asked for, so it is older than the label filter and a box cannot be found by its run label; look for it with `sandhold ls` or in the node's portal", sandboxremote.ErrNotSupported)
		}
		out = append(out, info(sb))
	}
	return out, nil
}

// Delete removes a sandbox (ErrNotFound when the node no longer has it).
func (b *Box) Delete(ctx context.Context, id string) error {
	cctx, cancel := context.WithTimeout(ctx, callWait)
	defer cancel()
	return notFound(b.api.DeleteSandbox(cctx, id))
}

// Extend gives a running box a new lifetime (the keep-alive of an active
// run): the node's timeout API, bounded like every small call.
func (b *Box) Extend(ctx context.Context, id string, seconds int) (time.Time, error) {
	if err := b.recheck(ctx, id); err != nil {
		return time.Time{}, err
	}
	cctx, cancel := context.WithTimeout(ctx, callWait)
	defer cancel()
	t, err := b.api.SetTimeout(cctx, id, seconds)
	return t, extendAnswer(err)
}

// recheck reads the live network of a box with a host list before its
// extension (SH3 re-review S-B): POST /v1/sandboxes/{id}/network/allow can
// widen a box after its create, and the box's report keeps the network it
// was made with, so the check reads GET /v1/sandboxes/{id}/network
// (LiveNetwork, liveRules). A box wider than asked is deleted and the
// extension refused with ErrNetworkWider. A read that fails (the node's 404
// "no network policy" included) or an answer that says nothing the check
// reads is let pass (the next extension reads again), so a lost read alone
// never ends a box. When the delete fails too, the box was not ended: the
// refusal is ErrRefused alone, so the run says the box's stop time and how
// to remove it. A mode or default action this client does not know
// (liveUnknown) refuses the extension with ErrRefused alone and does not
// delete the box: it runs to its stop time. It checks at each extension,
// not continuously.
func (b *Box) recheck(ctx context.Context, id string) error {
	v, ok := b.asked.Load(id)
	if !ok {
		return nil
	}
	asked, _ := v.([]string)
	rctx, cancel := context.WithTimeout(ctx, callWait)
	n, err := b.api.SandboxNetwork(rctx, id)
	cancel()
	if err != nil {
		return nil
	}
	verdict, why := checkLiveNetwork(asked, n, id)
	if verdict == liveUnknown {
		return fmt.Errorf("%w: %s", sandboxremote.ErrRefused, why)
	}
	if verdict != liveWider {
		return nil
	}
	var derr error
	for i := 0; i < deleteTries; i++ {
		dctx, dcancel := context.WithTimeout(context.WithoutCancel(ctx), callWait)
		derr = b.Delete(dctx, id)
		dcancel()
		if derr == nil || errors.Is(derr, sandboxremote.ErrNotFound) {
			b.asked.Delete(id)
			return fmt.Errorf("%w (%w): %s; the sandbox was ended", sandboxremote.ErrRefused, sandboxremote.ErrNetworkWider, why)
		}
	}
	return fmt.Errorf("%w: %s, and it could not be ended (%s): remove it with `sandhold rm %s` or in the node's portal", sandboxremote.ErrRefused, why, PlainLine(derr.Error()), id)
}

// extendAnswer sorts a lifetime call's failure into the keep-alive's
// classes (sandboxremote.Extender): the node's 404 is a box that is gone,
// any other client error but a timeout or a rate limit (408, 429) is the
// node's refusal, as is a redirect never followed; everything else (no
// answer, a server error, a rate limit, a dial failure) may pass and is
// retried.
func extendAnswer(err error) error {
	var ae *APIError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
		return fmt.Errorf("%w: %w", sandboxremote.ErrNotFound, err)
	case errors.As(err, &ae) && ae.Status/100 == 4 && ae.Status != http.StatusRequestTimeout && ae.Status != http.StatusTooManyRequests,
		errors.Is(err, ErrRedirect):
		return fmt.Errorf("%w: %w", sandboxremote.ErrRefused, err)
	}
	return err
}

var _ sandboxremote.Extender = (*Box)(nil)

// Reattach is not offered: the node ends a terminal session, and the
// command it runs, when its socket goes (contract terminal: the close
// "session ended"), so there is no running process to reconnect to.
func (b *Box) Reattach(context.Context, string, string) (sandboxremote.Process, error) {
	return nil, fmt.Errorf("sandhold: a terminal re-attach: %w", sandboxremote.ErrNotSupported)
}

// ---- files -----------------------------------------------------------------

// putFile writes one file (PUT /v1/sandboxes/{id}/files?path=&mode=, a raw
// body), as the node's sandbox user.
func (b *Box) putFile(ctx context.Context, id, p string, mode uint32, size int64, body io.Reader) error {
	sp, err := sandboxPath(id)
	if err != nil {
		return err
	}
	if !path.IsAbs(p) || path.Clean(p) != p {
		return fmt.Errorf("sandhold: upload path %q is not a clean absolute path", p)
	}
	q := url.Values{"path": {p}, "mode": {strconv.FormatUint(uint64(mode&0o7777), 8)}}
	cctx, cancel := context.WithTimeout(ctx, fileWait)
	defer cancel()
	res, err := b.api.send(cctx, request{method: http.MethodPut, path: sp + "/files", query: q, body: body, size: size, contentType: "application/octet-stream"})
	if err != nil {
		return notFound(err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxReply))
	return res.Body.Close()
}

// WriteFiles writes files into the box. One file (a secret, an upload part)
// is one PUT; several are packed into tar batches, each one PUT and one
// unpack, when the box has tar, so a workspace of thousands of files is not
// thousands of calls.
func (b *Box) WriteFiles(ctx context.Context, id string, files []sandboxremote.UploadFile) error {
	if len(files) > 1 && b.hasTar(ctx, id) {
		return b.writeTar(ctx, id, files)
	}
	for _, f := range files {
		if f.Size > maxUploadFile {
			return fmt.Errorf("sandhold: %s is %d bytes, over the %d a single upload carries", f.Path, f.Size, maxUploadFile)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		err = b.putFile(ctx, id, f.Path, f.Mode, f.Size, rc)
		_ = rc.Close()
		if err != nil {
			return fmt.Errorf("sandhold: upload %s: %w", f.Path, err)
		}
	}
	return nil
}

// hasTar reports (once per box) whether the box has tar.
func (b *Box) hasTar(ctx context.Context, id string) bool {
	if v, ok := b.tar.Load(id); ok {
		return v.(bool)
	}
	out, code, err := b.run(ctx, id, []string{"sh", "-c", "command -v tar >/dev/null 2>&1 && echo yes"}, 256)
	has := err == nil && code == 0 && strings.TrimSpace(string(out)) == "yes"
	b.tar.Store(id, has)
	return has
}

// unpackScript unpacks a batch at the root as the box user, then removes
// it. Argument: the batch's path.
const unpackScript = `tar -xf "$1" -C / --no-same-owner 2>&1; c=$?; rm -f -- "$1"; exit $c`

// writeTar packs files into batches under maxUploadFile and unpacks each.
func (b *Box) writeTar(ctx context.Context, id string, files []sandboxremote.UploadFile) error {
	for len(files) > 0 {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		n := 0
		for n < len(files) {
			f := files[n]
			if n > 0 && int64(buf.Len())+f.Size+1024 > maxUploadFile {
				break
			}
			if f.Size > maxUploadFile-1024 {
				return fmt.Errorf("sandhold: %s is %d bytes, over the %d a single upload carries", f.Path, f.Size, maxUploadFile)
			}
			if !path.IsAbs(f.Path) || path.Clean(f.Path) != f.Path {
				return fmt.Errorf("sandhold: upload path %q is not a clean absolute path", f.Path)
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			data, err := io.ReadAll(io.LimitReader(rc, f.Size+1))
			_ = rc.Close()
			if err != nil {
				return err
			}
			if int64(len(data)) != f.Size {
				return fmt.Errorf("sandhold: %s changed size while it was read", f.Path)
			}
			if err := tw.WriteHeader(&tar.Header{Name: strings.TrimPrefix(f.Path, "/"), Mode: int64(f.Mode & 0o7777), Size: f.Size, Typeflag: tar.TypeReg, ModTime: time.Now()}); err != nil {
				return err
			}
			if _, err := tw.Write(data); err != nil {
				return err
			}
			n++
		}
		if err := tw.Close(); err != nil {
			return err
		}
		batch := "/tmp/.observer-upload-" + nonce() + ".tar"
		if err := b.putFile(ctx, id, batch, 0o600, int64(buf.Len()), bytes.NewReader(buf.Bytes())); err != nil {
			return fmt.Errorf("sandhold: upload a batch of %d files: %w", n, err)
		}
		out, code, err := b.run(ctx, id, []string{"sh", "-c", unpackScript, "sh", batch}, 4096)
		if err != nil {
			return fmt.Errorf("sandhold: unpack a batch of %d files: %w", n, err)
		}
		if code != 0 {
			return fmt.Errorf("sandhold: unpacking a batch of %d files exited %d: %s", n, code, PlainLine(string(out)))
		}
		files = files[n:]
	}
	return nil
}

// ReadFile reads one file (GET /v1/sandboxes/{id}/files?path=), at most max
// bytes.
func (b *Box) ReadFile(ctx context.Context, id, p string, max int64) ([]byte, error) {
	sp, err := sandboxPath(id)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, fileWait)
	defer cancel()
	res, err := b.api.send(cctx, request{method: http.MethodGet, path: sp + "/files", query: url.Values{"path": {p}}, size: -1, accept: "application/octet-stream"})
	if err != nil {
		return nil, notFound(err)
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %s", ErrUnreachable, b.api.URL, Plain(err.Error()))
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("sandhold: %s is over %d bytes: %w", p, max, sandboxremote.ErrTooLarge)
	}
	return data, nil
}

// run is a one-shot command's output (stdout and stderr together, capped)
// and exit code.
func (b *Box) run(ctx context.Context, id string, argv []string, limit int64) ([]byte, int, error) {
	p, err := b.Exec(ctx, id, sandboxremote.ExecSpec{Argv: argv})
	if err != nil {
		return nil, 0, err
	}
	defer p.Close()
	out, _ := io.ReadAll(io.LimitReader(p, limit))
	code, err := p.Wait(ctx)
	return out, code, err
}

// nonce is a fresh random name part.
func nonce() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
