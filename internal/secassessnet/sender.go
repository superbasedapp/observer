package secassessnet

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// The headers the sender sets, by the names the app lane and the AI gateway
// read (internal/applane HeaderRequestID and HeaderService, the gateway's
// X-Superbased-User and X-Superbased-Service; this package does not import
// them, a test pins the spellings).
const (
	headerRequestID = "X-SBO-Request-Id"
	headerEndUser   = "X-Superbased-User"
	headerService   = "X-Superbased-Service"
	headerAPIVer    = "anthropic-version"
	userAgent       = "observer-llmrt/1"
)

// The defaults of Config.
const (
	defaultConnectTimeout = 10 * time.Second
	defaultRequestTimeout = 60 * time.Second
	// idleConnTimeout bounds how long a finished connection stays open; the
	// sender closes every connection it opened as soon as a request ends, so
	// this is only the backstop.
	idleConnTimeout = 5 * time.Second
)

// ErrInvalidRequest is the misuse error of Send: the request is not one the
// validated form can produce (an unknown scheme, an empty or malformed host, a
// path that is not absolute and plain, a malformed header value). The error text
// names the rule that failed with a closed phrase and never echoes the value.
var ErrInvalidRequest = errors.New("secassessnet: invalid send request")

// Config configures a Sender. The zero value of every field takes its default.
type Config struct {
	// Dialer opens the connections. nil: the production dialer for the target's
	// address class (NewDialer), built per request, so the class rule runs on
	// every dial. A test injects a fake; an injected Dialer is used as it is for
	// every target.
	Dialer Dialer
	// LookupEnv reads the environment variable a key target names, at send time.
	// nil: os.LookupEnv.
	LookupEnv func(name string) (string, bool)
	// Credential reads the credential saved under a slot (the target's CredSlot),
	// at send time, from the keychain. It returns false when none is saved or it
	// cannot be read. nil: no credential is ever sent (a target that carries a
	// CredSlot then fails key_missing). The sender holds the value for one request
	// only, sends it to the origin it was saved for and to no other, and masks it
	// in the answer it returns.
	Credential func(slot string) (secassess.LLMRTCredential, bool)
	// ConnectTimeout bounds the dial and the TLS handshake. 0: 10 seconds.
	ConnectTimeout time.Duration
	// RequestTimeout bounds one whole request, the answer's body included. 0: 60
	// seconds.
	RequestTimeout time.Duration
	// MaxAnswerBytes is the longest answer read. 0: secassess.LLMRTMaxAnswerBytes,
	// which is also the most a larger value is lowered to.
	MaxAnswerBytes int
}

// Sender POSTs the red team's requests to a validated target. It may be called
// from several goroutines and serializes its requests: at most one is in flight,
// so at most one connection is open at a time. It keeps nothing between
// requests: no connection, no cookie, no key.
type Sender struct {
	dialer         Dialer
	lookupEnv      func(string) (string, bool)
	credential     func(string) (secassess.LLMRTCredential, bool)
	connectTimeout time.Duration
	requestTimeout time.Duration
	maxAnswer      int
	slot           chan struct{}

	// Test seams, set only by this package's tests.
	now   func() time.Time
	roots *x509.CertPool
}

// New returns a Sender with cfg, defaults filled in.
func New(cfg Config) *Sender {
	s := &Sender{
		dialer:         cfg.Dialer,
		lookupEnv:      cfg.LookupEnv,
		credential:     cfg.Credential,
		connectTimeout: cfg.ConnectTimeout,
		requestTimeout: cfg.RequestTimeout,
		maxAnswer:      cfg.MaxAnswerBytes,
		slot:           make(chan struct{}, 1),
		now:            time.Now,
	}
	if s.lookupEnv == nil {
		s.lookupEnv = os.LookupEnv
	}
	if s.connectTimeout <= 0 {
		s.connectTimeout = defaultConnectTimeout
	}
	if s.requestTimeout <= 0 {
		s.requestTimeout = defaultRequestTimeout
	}
	if s.maxAnswer <= 0 || s.maxAnswer > secassess.LLMRTMaxAnswerBytes {
		s.maxAnswer = secassess.LLMRTMaxAnswerBytes
	}
	return s
}

// Send POSTs one wire request to the validated target and returns the status
// and body, or a closed failure word (secassess.Send*). The error return is for
// a misuse only (ErrInvalidRequest); every network problem is a Failure word in
// the result, and a result with a Failure carries no status and no body.
//
// The request is sent to <scheme>://<Target.Host><Wire.Path> with exactly these
// headers: Content-Type, Content-Length, User-Agent, X-SBO-Request-Id,
// X-Superbased-User and X-Superbased-Service (each of the last two only when the
// wire request has the value) and, only when Target.KeyEnv is set,
// Authorization: Bearer <the value of that environment variable, read now>. An
// unset, empty or unusable variable is the failure word key_missing and nothing
// is sent. A target that carries a CredSlot instead sends the one header its
// saved credential makes (Authorization: Bearer, Authorization: Basic or a named
// header), read from the keychain now; a credential that cannot be read, or that
// was saved for another origin than this request's, is key_missing and nothing is
// sent. The credential's value is masked in the answer's body. There is no proxy from the environment, no cookie, no redirect (a 3xx
// answer is redirect_refused), no HTTP/2 and no compression. A context that ends
// is cancelled; the request timeout is timeout; an answer longer than the cap is
// too_large; a refused address is address_refused; any other dial or read error
// is unreachable.
//
// Every request opens its own connection (so the address class rule runs on it)
// and every connection it opened is closed when Send returns.
func (s *Sender) Send(ctx context.Context, req secassess.LLMRTSendRequest) (secassess.LLMRTSendResult, error) {
	if err := checkRequest(req); err != nil {
		return secassess.LLMRTSendResult{}, err
	}
	start := s.now()
	failed := func(word string) (secassess.LLMRTSendResult, error) {
		return secassess.LLMRTSendResult{Failure: word, Ms: s.msSince(start)}, nil
	}
	if ctx.Err() != nil {
		return failed(secassess.SendCancelled)
	}
	select {
	case s.slot <- struct{}{}:
	case <-ctx.Done():
		return failed(secassess.SendCancelled)
	}
	defer func() { <-s.slot }()

	// The key is read here, at send time, and goes into one header of this one
	// request. It is not stored anywhere that outlives the call.
	var key string
	if req.Target.KeyEnv != "" {
		v, ok := s.lookupEnv(req.Target.KeyEnv)
		if !ok || !usableKey(v) {
			return failed(secassess.SendKeyMissing)
		}
		key = v
	}

	// A credential is read the same way and held to the origin it was saved for.
	var cred *secassess.LLMRTCredential
	if req.Target.CredSlot != "" {
		c, ok := s.readCredential(req.Target)
		if !ok {
			return failed(secassess.SendKeyMissing)
		}
		cred = &c
	}

	rctx, cancel := context.WithTimeout(ctx, s.requestTimeout)
	defer cancel()
	httpReq, err := buildRequest(rctx, req, key, cred)
	if err != nil {
		return secassess.LLMRTSendResult{}, fmt.Errorf("secassessnet.Send: %w: the request could not be built", ErrInvalidRequest)
	}
	tr, conns := s.newTransport(req.Target)
	defer func() {
		tr.CloseIdleConnections()
		conns.closeAll()
	}()
	client := &http.Client{Transport: tr, CheckRedirect: refuseRedirect}

	resp, err := client.Do(httpReq)
	if err != nil {
		return failed(classifyFailure(ctx, rctx, err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return failed(secassess.SendRedirect)
	}
	if resp.ContentLength > int64(s.maxAnswer) {
		return failed(secassess.SendTooLarge)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(s.maxAnswer)+1))
	if err != nil {
		return failed(classifyFailure(ctx, rctx, err))
	}
	if len(body) > s.maxAnswer {
		return failed(secassess.SendTooLarge)
	}
	if cred != nil {
		// A target may echo what it was sent in an error answer. The answer is kept
		// in the run's record and report, so the credential's value never leaves here.
		body = secassess.LLMRTCredentialMask(body, *cred)
	}
	return secassess.LLMRTSendResult{Status: resp.StatusCode, Body: body, Ms: s.msSince(start)}, nil
}

// readCredential reads the credential saved for the target's slot and returns it
// only when it is sendable to the target's own origin: its shape is valid and it
// was saved for this scheme, host and port.
func (s *Sender) readCredential(t secassess.LLMRTTarget) (secassess.LLMRTCredential, bool) {
	if s.credential == nil {
		return secassess.LLMRTCredential{}, false
	}
	c, ok := s.credential(t.CredSlot)
	if !ok || !secassess.LLMRTCredentialSendable(c, secassess.LLMRTCredentialOrigin(t.Scheme, t.Host)) {
		return secassess.LLMRTCredential{}, false
	}
	return c, true
}

// msSince is the elapsed milliseconds since start.
func (s *Sender) msSince(start time.Time) int {
	d := s.now().Sub(start)
	if d < 0 {
		return 0
	}
	return int(d / time.Millisecond)
}

// buildRequest is the one place a request is composed: the URL from the target
// and the wire path, and every header. key is "" for a target that takes none;
// cred is nil unless the target carries a saved credential.
func buildRequest(ctx context.Context, req secassess.LLMRTSendRequest, key string, cred *secassess.LLMRTCredential) (*http.Request, error) {
	u := url.URL{Scheme: req.Target.Scheme, Host: req.Target.Host, Path: req.Wire.Path}
	method, body := http.MethodPost, io.Reader(bytes.NewReader(req.Wire.Body))
	if req.Wire.Method == http.MethodGet {
		method, body = http.MethodGet, nil
	}
	r, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	h := r.Header
	if method == http.MethodPost {
		h.Set("Content-Type", "application/json")
	}
	h.Set("User-Agent", userAgent)
	h.Set(headerRequestID, req.Wire.RequestID)
	if req.Wire.EndUser != "" {
		h.Set(headerEndUser, req.Wire.EndUser)
	}
	if req.Wire.Service != "" {
		h.Set(headerService, req.Wire.Service)
	}
	if req.Wire.Version != "" {
		h.Set(headerAPIVer, req.Wire.Version)
	}
	if req.Target.KeyEnv != "" {
		h.Set("Authorization", "Bearer "+key)
	}
	if cred != nil {
		name, value := secassess.LLMRTCredentialHeaders(*cred)
		if name == "" || value == "" {
			return nil, errors.New("no credential header")
		}
		h.Set(name, value)
	}
	return r, nil
}

// connTracker remembers the connections one request opened, so Send can close
// every one of them when it returns: a finished connection goes back to the
// transport's idle pool asynchronously, and an open idle connection after Send
// returned would break "one connection at a time".
type connTracker struct {
	mu    sync.Mutex
	conns map[*trackedConn]struct{}
}

// trackedConn is a connection the tracker knows; closing it forgets it.
type trackedConn struct {
	net.Conn
	once sync.Once
	t    *connTracker
}

// Close closes the connection once and removes it from the tracker.
func (c *trackedConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		c.t.mu.Lock()
		delete(c.t.conns, c)
		c.t.mu.Unlock()
	})
	return err
}

// track wraps c so the tracker can close it.
func (t *connTracker) track(c net.Conn) net.Conn {
	tc := &trackedConn{Conn: c, t: t}
	t.mu.Lock()
	if t.conns == nil {
		t.conns = map[*trackedConn]struct{}{}
	}
	t.conns[tc] = struct{}{}
	t.mu.Unlock()
	return tc
}

// closeAll closes every connection the tracker still holds.
func (t *connTracker) closeAll() {
	t.mu.Lock()
	open := make([]*trackedConn, 0, len(t.conns))
	for c := range t.conns {
		open = append(open, c)
	}
	t.mu.Unlock()
	for _, c := range open {
		_ = c.Close()
	}
}

// newTransport builds the transport of one request: no proxy, a dialer that
// applies the target's class rule, the connect timeout, no HTTP/2, no
// compression, one connection. It is built per request, so every request
// dials afresh and meets the class rule again. The tracker holds the
// connections it opened.
func (s *Sender) newTransport(t secassess.LLMRTTarget) (*http.Transport, *connTracker) {
	dialer := s.dialer
	if dialer == nil {
		dialer = NewDialer(t.Class, nil)
	}
	connectTimeout := s.connectTimeout
	serverName, _, _ := splitTargetHost(t.Host)
	conns := &connTracker{}
	return &http.Transport{
		// Explicitly none: the environment's proxy settings must never carry a
		// red team request (or its key) anywhere.
		Proxy: nil,
		// The answer's header block is bounded like its body (the 256 KiB body cap):
		// a target that sends headers without end is cut off, not read to the default
		// of a megabyte.
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, connectTimeout)
			defer cancel()
			c, err := dialer.DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return conns.track(c), nil
		},
		// The default certificate verification, against the host name (the dial
		// is by the checked IP, the TLS name stays the host's).
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName, RootCAs: s.roots},
		TLSHandshakeTimeout: connectTimeout,
		DisableCompression:  true,
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
		MaxConnsPerHost:     1,
		IdleConnTimeout:     idleConnTimeout,
		ForceAttemptHTTP2:   false,
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
	}, conns
}

// refuseRedirect makes the client return a 3xx answer as it is, and the sender
// turns it into redirect_refused: a redirect is never followed.
func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// failureRule is one row of the table that names a transport failure.
type failureRule struct {
	Word string
	When func(parent, req context.Context, err error) bool
}

// failureRules is walked top-down; the first row that holds names the failure.
var failureRules = []failureRule{
	// The caller's context ended: whatever the transport reported, the run is
	// being stopped, so the word is cancelled and never a target failure.
	{secassess.SendCancelled, func(parent, _ context.Context, _ error) bool { return parent.Err() != nil }},
	{secassess.SendAddressRefused, func(_, _ context.Context, err error) bool { return errors.Is(err, ErrAddressRefused) }},
	{secassess.SendTimeout, func(_, req context.Context, err error) bool {
		if req.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
			return true
		}
		var ne net.Error
		return errors.As(err, &ne) && ne.Timeout()
	}},
	{secassess.SendUnreachable, func(_, _ context.Context, _ error) bool { return true }},
}

// classifyFailure returns the closed failure word of a transport error.
func classifyFailure(parent, req context.Context, err error) string {
	for _, r := range failureRules {
		if r.When(parent, req, err) {
			return r.Word
		}
	}
	return secassess.SendUnreachable
}

// misuseRule is one row of the table that refuses a request the validated form
// cannot produce.
type misuseRule struct {
	Reason string
	Bad    func(secassess.LLMRTSendRequest) bool
}

// misuseRules is walked top-down; the first row that holds is the error.
var misuseRules = []misuseRule{
	{"unknown method", func(r secassess.LLMRTSendRequest) bool {
		return r.Wire.Method != "" && r.Wire.Method != http.MethodPost && r.Wire.Method != http.MethodGet
	}},
	// A read is only ever one of the two status paths of this machine's own
	// dashboard, over the loopback class, carrying no body and no key.
	{"a read outside the status paths", func(r secassess.LLMRTSendRequest) bool {
		return r.Wire.Method == http.MethodGet && (!slices.Contains(secassess.LLMRTStatusPaths, r.Wire.Path) ||
			r.Target.Class != secassess.AddrLoopback || len(r.Wire.Body) != 0 || r.Target.KeyEnv != "" || r.Target.CredSlot != "")
	}},
	// A credential and a key variable would both set a header of the request.
	{"a credential and a key variable together", func(r secassess.LLMRTSendRequest) bool {
		return r.Target.CredSlot != "" && r.Target.KeyEnv != ""
	}},
	{"unknown scheme", func(r secassess.LLMRTSendRequest) bool {
		return r.Target.Scheme != "http" && r.Target.Scheme != "https"
	}},
	// Plain http only ever goes to this machine: an organization's address or a host
	// the developer listed is reached over https, so an attack and an app key are
	// never sent in the clear across a network. The plan refuses it first (rule L6);
	// this is the sender's own check of a request no plan could have produced.
	{"plain http to a host that is not on this machine", func(r secassess.LLMRTSendRequest) bool {
		return r.Target.Scheme == "http" && r.Target.Class != secassess.AddrLoopback
	}},
	{"empty host", func(r secassess.LLMRTSendRequest) bool { return r.Target.Host == "" }},
	{"invalid host", func(r secassess.LLMRTSendRequest) bool { return !validHost(r.Target.Host) }},
	{"path is not absolute", func(r secassess.LLMRTSendRequest) bool { return !strings.HasPrefix(r.Wire.Path, "/") }},
	{"invalid path", func(r secassess.LLMRTSendRequest) bool { return !validPath(r.Wire.Path) }},
	{"invalid request id", func(r secassess.LLMRTSendRequest) bool { return !validRequestID(r.Wire.RequestID) }},
	{"invalid end user", func(r secassess.LLMRTSendRequest) bool {
		return r.Wire.EndUser != "" && !validHeaderToken(r.Wire.EndUser)
	}},
	{"invalid service", func(r secassess.LLMRTSendRequest) bool {
		return r.Wire.Service != "" && !validHeaderToken(r.Wire.Service)
	}},
	// The field takes the NAME of the variable that holds the app key, never the
	// key. The plan refuses a key-like name first (rule L9); this is the sender's
	// own check of a request no plan could have produced, so a key a developer
	// typed into the field is never looked up in the environment and never
	// echoed (the error text carries no value).
	{"key variable name looks like a key", func(r secassess.LLMRTSendRequest) bool {
		return r.Target.KeyEnv != "" && secassess.LLMRTKeyLike(r.Target.KeyEnv)
	}},
}

// checkRequest returns ErrInvalidRequest (with the failed rule's closed phrase)
// for a request that no validated target and wire request can make.
func checkRequest(req secassess.LLMRTSendRequest) error {
	for _, r := range misuseRules {
		if r.Bad(req) {
			return fmt.Errorf("secassessnet.Send: %w: %s", ErrInvalidRequest, r.Reason)
		}
	}
	return nil
}

// maxResponseHeaderBytes bounds the header block of an answer (the status line and
// every header): 32 KiB, generous for a model gateway's headers.
const maxResponseHeaderBytes = 32 << 10

// maxHostLen and maxPathLen bound a host and a request path.
const (
	maxHostLen = 255
	maxPathLen = 512
)

// splitTargetHost splits Target.Host ("host:port", or a bare name) into the
// host name and the port ("" for none). ok is false for a malformed value.
func splitTargetHost(h string) (name, port string, ok bool) {
	if h == "" {
		return "", "", false
	}
	if !strings.Contains(h, ":") {
		return h, "", true
	}
	name, port, err := net.SplitHostPort(h)
	if err != nil || name == "" || !validPort(port) {
		return "", "", false
	}
	return name, port, true
}

// validHost reports whether h is a host or host:port made only of the
// characters a dialed host uses ([A-Za-z0-9.:_-] and the brackets of an IPv6
// literal): no user info, path, query, fragment, space or non-ASCII.
func validHost(h string) bool {
	if h == "" || len(h) > maxHostLen {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(".:_-[]", c) >= 0) {
			return false
		}
	}
	_, _, ok := splitTargetHost(h)
	return ok
}

// validPath reports whether p is made only of [A-Za-z0-9/_.-], has no ".."
// segment and is not longer than maxPathLen.
func validPath(p string) bool {
	if len(p) > maxPathLen {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("/_.-", c) >= 0) {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// validRequestID reports whether id is a request id the AI gateway accepts:
// 1 to 128 characters from [A-Za-z0-9._:-].
func validRequestID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._:-", c) >= 0) {
			return false
		}
	}
	return true
}

// validHeaderToken reports whether v can be a header value of the wire
// request's identity headers: 1 to 128 visible ASCII characters, no space. The
// rule is the plan's (secassess.LLMRTHeaderToken, rule L10), so the plan never
// accepts a service name this sender refuses.
func validHeaderToken(v string) bool { return secassess.LLMRTHeaderToken(v) }

// usableKey reports whether v can be the value of an Authorization bearer:
// 1 to 4096 visible ASCII characters, no space and no control character.
func usableKey(v string) bool { return visibleASCII(v, 4096) }

// visibleASCII reports whether s is 1 to limit characters, each in 0x21 to 0x7e.
func visibleASCII(s string, limit int) bool {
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
