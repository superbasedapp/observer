package detectorsnet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/detectors"
	"github.com/marmutapp/superbased-observer/internal/netguard"
	"github.com/marmutapp/superbased-observer/internal/vendorapi/cloudsign"
)

// CredentialSource opens detectorID's credential for org: ok is false when
// none is stored.
type CredentialSource func(ctx context.Context, org, detectorID string) (Credential, bool, error)

// Upstream sends body (a chat completion request) to org's own gateway
// upstream upstreamID and returns the upstream's status and body.
type Upstream func(ctx context.Context, org, upstreamID string, body []byte) (status int, resp []byte, err error)

// Embedder embeds text with model through org's own embeddings (contract
// E-1).
type Embedder func(ctx context.Context, org, model, text string) ([]float32, error)

// ExampleSource returns the embedded examples of org's semantic detector
// detectorID (at most detectors.MaxExamplesPerCheck), leaving out any that do
// not open or were embedded with another model. An empty set makes the call
// an error, never a clean pass: a check with nothing to compare against
// cannot decide, so its fail mode applies.
type ExampleSource func(ctx context.Context, org, detectorID string) ([]detectors.Example, error)

// TokenSource returns a managed-identity bearer token for resource
// (structurally the agentid keyprovider's TokenSource; not imported).
type TokenSource interface {
	Token(ctx context.Context, resource string) (string, error)
}

// Options configures an Executor. Every dependency is injected; a nil one
// makes the calls that need it refused.
type Options struct {
	// Credentials opens a detector's sealed credential.
	Credentials CredentialSource
	// Upstream reaches the org's own gateway upstreams.
	Upstream Upstream
	// Embed and Examples run the semantic check.
	Embed    Embedder
	Examples ExampleSource
	// Tokens mints Azure managed-identity tokens. A token is only ever sent
	// to a host detectors.ManagedIdentityHostAllowed accepts.
	Tokens TokenSource
	// Pooled: this executor runs on a pooled (multi-tenant) server, whose
	// own identity is not any tenant's. A detector that authenticates
	// with the server's identity (Azure managed identity) is refused before
	// anything is sent, whatever Tokens holds (lead ruling L-226).
	Pooled bool
	// Meter counts every call; nil counts nothing.
	Meter *detectors.Meter
	// Now is the clock of request signatures (SigV4, the hook signature);
	// nil is time.Now.
	Now func() time.Time
	// DialTimeout bounds one connection attempt; DefaultDialTimeout when
	// <= 0.
	DialTimeout time.Duration
	// MaxResponseBytes bounds a response body; detectors.MaxResponseBytes
	// when <= 0 or larger.
	MaxResponseBytes int64
	// CustomerHTTP and VendorHTTP replace the public-only clients New
	// builds (test seams).
	CustomerHTTP, VendorHTTP *http.Client
}

// Executor defaults.
const (
	// DefaultDialTimeout is the connect timeout of the clients New builds.
	DefaultDialTimeout = 3 * time.Second
	// maxParallel bounds the requests of one call in flight at once.
	maxParallel = 4
)

// Executor runs detector calls. It is safe for concurrent use.
type Executor struct {
	o        Options
	customer *http.Client
	vendor   *http.Client
	maxResp  int64
}

// New builds an Executor. The customer-URL and vendor clients dial public
// addresses only, follow no redirect, and bound the connect and the whole
// request (detectors.MaxTimeout; each call's own deadline is shorter).
func New(o Options) *Executor {
	return newExecutor(o, netguard.Policy{})
}

// newExecutor builds an Executor whose customer-URL client dials under
// policy (tests admit loopback with it; New passes the public-only zero
// policy).
func newExecutor(o Options, policy netguard.Policy) *Executor {
	if o.DialTimeout <= 0 {
		o.DialTimeout = DefaultDialTimeout
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	e := &Executor{o: o, customer: o.CustomerHTTP, vendor: o.VendorHTTP, maxResp: o.MaxResponseBytes}
	if e.maxResp <= 0 || e.maxResp > detectors.MaxResponseBytes {
		e.maxResp = detectors.MaxResponseBytes
	}
	if e.customer == nil {
		e.customer = guardedClient(policy, o.DialTimeout)
	}
	if e.vendor == nil {
		e.vendor = guardedClient(netguard.Policy{}, o.DialTimeout)
	}
	return e
}

// guardedClient is the one client constructor: netguard's dialer under
// policy, no redirects, the connect timeout and detectors.MaxTimeout overall.
func guardedClient(policy netguard.Policy, dial time.Duration) *http.Client {
	return netguard.NewClient(netguard.Options{
		Policy:       policy,
		MaxRedirects: -1,
		Timeout:      detectors.MaxTimeout,
		DialTimeout:  dial,
	})
}

// failure is a failed call: its outcome and an admin-safe message.
type failure struct {
	outcome detectors.Outcome
	msg     string
}

func fail(o detectors.Outcome, format string, args ...any) *failure {
	return &failure{outcome: o, msg: fmt.Sprintf(format, args...)}
}

// result is one request's answer.
type result struct {
	v     detectors.Verdict
	units int64
	f     *failure
}

// Call runs one call of detector c for org over in, under timeout
// (detectors.EffectiveTimeout's value; <= 0 uses it). It never returns a
// credential or content in an error. The outcome is detectors.OutcomeOK only
// when every response was read; on any other outcome the verdict is empty
// and the fail mode applies. The meter records every call that was
// attempted (a call with nothing to send, every segment empty, is not one).
func (e *Executor) Call(ctx context.Context, org string, c detectors.Config, in detectors.Input, timeout time.Duration) (detectors.Verdict, detectors.Outcome, error) {
	a, ok := detectors.Lookup(c.Kind)
	if !ok {
		return detectors.Verdict{}, detectors.OutcomeRefused, fmt.Errorf("detectorsnet: detector %q: unknown kind", c.ID)
	}
	start := time.Now()
	v, units, sent, f, cred := e.call(ctx, org, a, c, in, timeout)
	if f == nil && !sent {
		return detectors.Verdict{}, detectors.OutcomeOK, nil
	}
	outcome := detectors.OutcomeOK
	if f != nil {
		outcome = f.outcome
	}
	e.o.Meter.Record(org, a, c.ID, units, time.Since(start), outcome)
	if f != nil {
		return detectors.Verdict{}, outcome, fmt.Errorf("detectorsnet: detector %q %s: %s", c.ID, outcome, scrub(f.msg, cred))
	}
	return v, detectors.OutcomeOK, nil
}

// call runs the call; sent reports whether anything was attempted.
func (e *Executor) call(ctx context.Context, org string, a detectors.Adapter, c detectors.Config, in detectors.Input, timeout time.Duration) (v detectors.Verdict, units int64, sent bool, f *failure, cred Credential) {
	if err := detectors.ValidateConfigFor(c, detectors.Placement{Pooled: e.o.Pooled}); err != nil {
		return v, 0, true, fail(detectors.OutcomeRefused, "%v", err), cred
	}
	if !c.Enabled {
		return v, 0, true, fail(detectors.OutcomeRefused, "the detector is disabled"), cred
	}
	if err := detectors.CheckInput(a, in); err != nil {
		return v, 0, true, fail(detectors.OutcomeRefused, "%v", err), cred
	}
	if timeout <= 0 {
		timeout = detectors.EffectiveTimeout(a, c, 0)
	}
	if timeout > detectors.MaxTimeout {
		timeout = detectors.MaxTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if a.Transport == detectors.TransportEmbedder {
		v, units, sent, f = e.semantic(ctx, org, c, in)
		return v, units, sent, f, cred
	}
	reqs, err := a.Build(c, in)
	if err != nil {
		return v, 0, true, fail(detectors.OutcomeRefused, "%v", err), cred
	}
	if len(reqs) == 0 {
		return v, 0, false, nil, cred
	}
	cred, f = e.credential(ctx, org, a, c, reqs)
	if f != nil {
		return v, 0, true, f, cred
	}
	send := e.sender(a, c, org, cred)
	if send == nil {
		return v, 0, true, fail(detectors.OutcomeRefused, "no route for the %s transport", a.Transport), cred
	}
	results, f := fanOut(ctx, len(reqs), func(ctx context.Context, i int) result { return send(ctx, reqs[i]) })
	if f != nil {
		return v, 0, true, f, cred
	}
	v, units, f = merge(results)
	return v, units, true, f, cred
}

// signNeedsCredential is the table of sign kinds that read a stored
// credential (managed identity, an upstream and an unsigned request do not).
var signNeedsCredential = map[detectors.SignKind]bool{
	detectors.SignSigV4:    true,
	detectors.SignAzureKey: true,
	detectors.SignBearer:   true,
	detectors.SignHookHMAC: true,
}

// credential opens the detector's credential when a request needs one.
func (e *Executor) credential(ctx context.Context, org string, a detectors.Adapter, c detectors.Config, reqs []detectors.Request) (Credential, *failure) {
	need := false
	for _, r := range reqs {
		need = need || signNeedsCredential[r.Sign]
	}
	if !need || e.o.Credentials == nil {
		return Credential{}, nil
	}
	type got struct {
		c  Credential
		ok bool
	}
	g, err := await(ctx, func() (got, error) {
		cr, ok, err := e.o.Credentials(ctx, org, c.ID)
		return got{cr, ok}, err
	})
	if err != nil {
		if o := classify(ctx, err); o == detectors.OutcomeTimeout {
			return Credential{}, fail(o, "the deadline passed while opening the credential")
		}
		return Credential{}, fail(detectors.OutcomeError, "the credential could not be opened")
	}
	if !g.ok {
		return Credential{}, nil
	}
	return g.c, nil
}

// sender returns the function that sends one request of a's transport.
func (e *Executor) sender(a detectors.Adapter, c detectors.Config, org string, cred Credential) func(context.Context, detectors.Request) result {
	switch a.Transport {
	case detectors.TransportVendorAWS, detectors.TransportVendorOpenAI:
		return func(ctx context.Context, r detectors.Request) result { return e.sendHTTP(ctx, e.vendor, a, c, r, cred) }
	case detectors.TransportCustomerURL:
		return func(ctx context.Context, r detectors.Request) result {
			return e.sendHTTP(ctx, e.customer, a, c, r, cred)
		}
	case detectors.TransportUpstream:
		if e.o.Upstream == nil {
			return nil
		}
		return func(ctx context.Context, r detectors.Request) result { return e.sendUpstream(ctx, org, a, c, r) }
	}
	return nil
}

// sendHTTP sends one request with client and parses its answer.
func (e *Executor) sendHTTP(ctx context.Context, client *http.Client, a detectors.Adapter, c detectors.Config, r detectors.Request, cred Credential) result {
	hreq, err := http.NewRequestWithContext(ctx, r.Method, r.URL, bytes.NewReader(r.Body))
	if err != nil {
		return result{f: fail(detectors.OutcomeRefused, "the request URL is not usable")}
	}
	for k, v := range r.Header {
		hreq.Header.Set(k, v)
	}
	if f := e.authorize(ctx, a, hreq, r, cred); f != nil {
		return result{f: f}
	}
	resp, err := client.Do(hreq)
	if err != nil {
		return result{f: transportFailure(ctx, err)}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, e.maxResp+1))
	if err != nil {
		return result{f: transportFailure(ctx, err)}
	}
	return e.parse(a, c, r, resp.StatusCode, body)
}

// sendUpstream sends one request through the org's own upstream.
func (e *Executor) sendUpstream(ctx context.Context, org string, a detectors.Adapter, c detectors.Config, r detectors.Request) result {
	type answer struct {
		status int
		body   []byte
	}
	ans, err := await(ctx, func() (answer, error) {
		s, b, err := e.o.Upstream(ctx, org, c.UpstreamID, r.Body)
		return answer{s, b}, err
	})
	if err != nil {
		return result{f: transportFailure(ctx, err)}
	}
	return e.parse(a, c, r, ans.status, ans.body)
}

// parse bounds and parses one answer.
func (e *Executor) parse(a detectors.Adapter, c detectors.Config, r detectors.Request, status int, body []byte) result {
	if int64(len(body)) > e.maxResp {
		return result{f: fail(detectors.OutcomeError, "the response is over %d bytes", e.maxResp)}
	}
	if status < 200 || status > 299 {
		return result{f: fail(detectors.OutcomeError, "the detector answered status %d", status)}
	}
	v, err := a.Parse(c, r, status, body)
	if err != nil {
		return result{f: fail(detectors.OutcomeError, "%v", err)}
	}
	units := v.Units
	if units <= 0 && (a.Unit == detectors.UnitRequest || a.Unit == detectors.UnitCall) {
		units = 1
	}
	return result{v: v, units: units}
}

// authorize applies the credential the request's SignKind names.
func (e *Executor) authorize(ctx context.Context, a detectors.Adapter, hreq *http.Request, r detectors.Request, cred Credential) *failure {
	missing := func(field string) *failure {
		return fail(detectors.OutcomeRefused, "no %s is stored for this detector", field)
	}
	switch r.Sign {
	case detectors.SignNone:
		return nil
	case detectors.SignSigV4:
		if cred.AccessKeyID == "" || cred.SecretAccessKey == "" {
			return missing("AWS access key")
		}
		return e.signSigV4(hreq, r, cred)
	case detectors.SignAzureKey:
		if cred.APIKey == "" {
			return missing("api_key")
		}
		hreq.Header.Set("Ocp-Apim-Subscription-Key", cred.APIKey)
		return nil
	case detectors.SignAzureToken:
		// The config rules already refuse both cases; this is the send-time
		// boundary, so a defect upstream never puts the server's token on
		// the wire to a host outside Azure AI services, or on a pooled server.
		if e.o.Pooled {
			return fail(detectors.OutcomeRefused, "managed identity is not offered on a server shared by many organizations")
		}
		if !detectors.ManagedIdentityHostAllowed(hreq.URL.Hostname()) {
			return fail(detectors.OutcomeRefused, "a managed identity token is sent only to an Azure AI services endpoint")
		}
		if e.o.Tokens == nil {
			return fail(detectors.OutcomeRefused, "no managed identity is configured on this server")
		}
		tok, err := await(ctx, func() (string, error) { return e.o.Tokens.Token(ctx, r.AzureResource) })
		if err != nil || tok == "" {
			if classify(ctx, err) == detectors.OutcomeTimeout {
				return fail(detectors.OutcomeTimeout, "the deadline passed while getting a managed identity token")
			}
			return fail(detectors.OutcomeError, "no managed identity token for the resource")
		}
		hreq.Header.Set("Authorization", "Bearer "+tok)
		return nil
	case detectors.SignBearer:
		if cred.APIKey == "" {
			if requires(a, "api_key") {
				return missing("api_key")
			}
			return nil
		}
		hreq.Header.Set("Authorization", "Bearer "+cred.APIKey)
		return nil
	case detectors.SignHookHMAC:
		if len(cred.HookSecret) < detectors.MinHookSecretBytes {
			return missing("hook_secret")
		}
		sig := detectors.HookSignature([]byte(cred.HookSecret), e.o.Now(), r.Body)
		if sig == "" {
			return missing("hook_secret")
		}
		hreq.Header.Set(detectors.HookSignatureHeader, sig)
		if cred.APIKey != "" {
			hreq.Header.Set("Authorization", "Bearer "+cred.APIKey)
		}
		return nil
	}
	return fail(detectors.OutcomeRefused, "unknown sign kind")
}

// requires reports whether a's row cannot be called without field.
func requires(a detectors.Adapter, field string) bool {
	for _, f := range detectors.CredentialRequired(a) {
		if f == field {
			return true
		}
	}
	return false
}

// signSigV4 signs hreq with SigV4 over the exact body, the Content-Type and
// the session token (when one is set, it is signed too).
func (e *Executor) signSigV4(hreq *http.Request, r detectors.Request, cred Credential) *failure {
	u := hreq.URL
	headers := map[string]string{}
	for k, v := range r.Header {
		headers[strings.ToLower(k)] = v
	}
	if cred.SessionToken != "" {
		headers["x-amz-security-token"] = cred.SessionToken
	}
	var query map[string][]string
	if q := u.Query(); len(q) > 0 {
		query = q
		u.RawQuery = cloudsign.CanonicalQuery(q)
	}
	set, err := cloudsign.SignSigV4(cloudsign.Request{
		Method:  r.Method,
		Host:    strings.ToLower(u.Host),
		Path:    u.Path,
		Query:   query,
		Headers: headers,
		Payload: r.Body,
	}, cloudsign.AccessKey{ID: cred.AccessKeyID, Secret: cred.SecretAccessKey}, cloudsign.SigV4Params{
		Region:  r.AWSRegion,
		Service: r.AWSService,
		Time:    e.o.Now(),
	})
	if err != nil {
		return fail(detectors.OutcomeRefused, "the request could not be signed (check the stored AWS key's shape)")
	}
	for k, v := range set {
		hreq.Header.Set(k, v)
	}
	if cred.SessionToken != "" {
		hreq.Header.Set("X-Amz-Security-Token", cred.SessionToken)
	}
	return nil
}

// semantic runs the semantic check: each non-empty segment's embedding
// against the detector's examples.
func (e *Executor) semantic(ctx context.Context, org string, c detectors.Config, in detectors.Input) (detectors.Verdict, int64, bool, *failure) {
	if e.o.Embed == nil || e.o.Examples == nil {
		return detectors.Verdict{}, 0, true, fail(detectors.OutcomeRefused, "no embeddings are wired on this server")
	}
	var segs []int
	for i, s := range in.Segments {
		if strings.TrimSpace(s) != "" {
			segs = append(segs, i)
		}
	}
	if len(segs) == 0 {
		return detectors.Verdict{}, 0, false, nil
	}
	examples, err := await(ctx, func() ([]detectors.Example, error) { return e.o.Examples(ctx, org, c.ID) })
	if err != nil {
		if classify(ctx, err) == detectors.OutcomeTimeout {
			return detectors.Verdict{}, 0, true, fail(detectors.OutcomeTimeout, "the deadline passed while reading the examples")
		}
		return detectors.Verdict{}, 0, true, fail(detectors.OutcomeError, "the examples could not be read")
	}
	// A check with nothing to compare against cannot decide: it is an error
	// (the fail mode applies), never a clean pass (review W2-EXTDET D3). The
	// example source drops examples it cannot open (a rekeyed keystore) or
	// that were embedded with another model, so this covers those too.
	if len(examples) == 0 {
		return detectors.Verdict{}, 0, true, fail(detectors.OutcomeError, "the semantic check has no usable examples (none stored, none readable, or none embedded with the check's model)")
	}
	results, f := fanOut(ctx, len(segs), func(ctx context.Context, i int) result {
		seg := segs[i]
		vec, err := await(ctx, func() ([]float32, error) { return e.o.Embed(ctx, org, c.Model, in.Segments[seg]) })
		if err != nil {
			if classify(ctx, err) == detectors.OutcomeTimeout {
				return result{f: fail(detectors.OutcomeTimeout, "the deadline passed while embedding")}
			}
			return result{f: fail(detectors.OutcomeError, "the embeddings call failed")}
		}
		id, score, ok, err := detectors.BestMatch(vec, examples)
		if err != nil {
			return result{units: 1, f: fail(detectors.OutcomeError, "%v", err)}
		}
		if !ok {
			// No example could be compared with this segment's embedding (a
			// dimension mismatch: another embedding model): undecided.
			return result{units: 1, f: fail(detectors.OutcomeError, "no example could be compared with segment %d's embedding (another embedding model or dimension)", seg)}
		}
		return result{v: detectors.SemanticVerdict(seg, id, score, ok), units: 1}
	})
	if f != nil {
		return detectors.Verdict{}, 0, true, f
	}
	v, units, f := merge(results)
	return v, units, true, f
}

// fanOut runs n jobs, at most maxParallel at once, and returns when every
// job is done or the deadline passes (a job that ignores its context cannot
// hold the call past its deadline).
func fanOut(ctx context.Context, n int, job func(context.Context, int) result) ([]result, *failure) {
	results := make([]result, n)
	sem := make(chan struct{}, maxParallel)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[i] = result{f: fail(classify(ctx, ctx.Err()), "%s", deadlineText(ctx))}
				return
			}
			defer func() { <-sem }()
			results[i] = job(ctx, i)
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return results, nil
	case <-ctx.Done():
		return nil, fail(classify(ctx, ctx.Err()), "%s", deadlineText(ctx))
	}
}

// merge folds per-request results into one verdict (findings already carry
// Input.Segments indexes). The first failed request decides the outcome;
// the units of the requests that were answered are still counted.
func merge(results []result) (detectors.Verdict, int64, *failure) {
	var v detectors.Verdict
	var units int64
	var first *failure
	for _, r := range results {
		units += r.units
		if r.f != nil {
			if first == nil {
				first = r.f
			}
			continue
		}
		v.Findings = append(v.Findings, r.v.Findings...)
		v.Blocked = v.Blocked || r.v.Blocked
		for seg, text := range r.v.Replacements {
			if v.Replacements == nil {
				v.Replacements = map[int]string{}
			}
			v.Replacements[seg] = text
		}
	}
	v.Units = units
	if first != nil {
		return detectors.Verdict{}, units, first
	}
	return v, units, nil
}

// await runs fn and returns its answer, or the context's error when the
// deadline passes first.
func await[T any](ctx context.Context, fn func() (T, error)) (T, error) {
	type answer struct {
		v   T
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		v, err := fn()
		ch <- answer{v, err}
	}()
	select {
	case a := <-ch:
		return a.v, a.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// outcomeRule is one row of the error classification table, walked
// top-down.
type outcomeRule struct {
	when    func(ctx context.Context, err error) bool
	outcome detectors.Outcome
}

var outcomeRules = []outcomeRule{
	// The public-only dialer or the redirect rule refused the destination.
	{func(_ context.Context, err error) bool { return errors.Is(err, netguard.ErrRefused) }, detectors.OutcomeRefused},
	// The call's deadline passed.
	{func(ctx context.Context, err error) bool {
		return errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)
	}, detectors.OutcomeTimeout},
	// A connect or read timeout of the transport.
	{func(_ context.Context, err error) bool {
		var ne net.Error
		return errors.As(err, &ne) && ne.Timeout()
	}, detectors.OutcomeTimeout},
}

// classify maps an error to an outcome; anything the table does not name is
// OutcomeError.
func classify(ctx context.Context, err error) detectors.Outcome {
	if err == nil {
		return detectors.OutcomeError
	}
	for _, r := range outcomeRules {
		if r.when(ctx, err) {
			return r.outcome
		}
	}
	return detectors.OutcomeError
}

// deadlineText describes why a context ended.
func deadlineText(ctx context.Context) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "the deadline passed"
	}
	return "the call was canceled"
}

// transportFailure turns a transport error into a failure. A *url.Error's
// URL is dropped (a customer URL may carry a secret in its query); the inner
// error names the dial or the refusal.
func transportFailure(ctx context.Context, err error) *failure {
	o := classify(ctx, err)
	if o == detectors.OutcomeTimeout {
		return fail(o, "%s", "the deadline passed")
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return fail(o, "%v", err)
}

// scrub removes every credential value from a message.
func scrub(msg string, c Credential) string {
	for _, v := range c.values() {
		msg = strings.ReplaceAll(msg, v, "[redacted]")
	}
	return msg
}
