package secassessapinet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessapi"
)

// UserAgent is the one User-Agent every request carries.
const UserAgent = "superbased-observer-apitest/1"

// hidden replaces a token found in an answer.
const hidden = "[hidden]"

// ErrRefused wraps every refusal of the loopback rule.
var ErrRefused = errors.New("secassessapinet: refused")

// Default limits, used when the config leaves a value at zero.
const (
	DefaultTimeout = 10 * time.Second
	DefaultMaxBody = 256 * 1024
	// MaxHeaderBytes caps a response's header block.
	MaxHeaderBytes = 64 * 1024
)

// Cred is the credential of one account as the sender needs it: the header it
// travels in, the full header value, and the token alone (so the sender can hide
// it wherever it turns up). Its String never prints a value.
type Cred struct {
	Header string
	Value  string
	Token  string
}

// String never prints the token.
func (c Cred) String() string { return "credential(" + c.Header + ")" }

// GoString never prints the token.
func (c Cred) GoString() string { return c.String() }

// Config is a sender's settings.
type Config struct {
	// Timeout is the most one request takes; 0 reads as DefaultTimeout.
	Timeout time.Duration
	// MaxBody is the most response body bytes kept; 0 reads as DefaultMaxBody.
	MaxBody int
	// Credential returns the credential of an account slot, false when the slot
	// holds none. It is called at send time, never cached.
	Credential func(slot string) (Cred, bool)
	// LookupIP resolves the host once; nil uses the system resolver. A test seam.
	LookupIP func(ctx context.Context, host string) ([]net.IP, error)
}

// Sender sends a run's requests to one loopback base.
type Sender struct {
	base secassessapi.Base
	cfg  Config

	once   sync.Once
	ip     net.IP
	ipErr  error
	client *http.Client
}

// New builds a sender for a validated base. Nothing is dialed until the first
// Send.
func New(base secassessapi.Base, cfg Config) *Sender {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = DefaultMaxBody
	}
	return &Sender{base: base, cfg: cfg}
}

// Close releases idle connections.
func (s *Sender) Close() {
	if s.client != nil {
		s.client.CloseIdleConnections()
	}
}

// init resolves the host once and builds the client.
func (s *Sender) init(ctx context.Context) error {
	s.once.Do(func() {
		if s.base.Port < 1 || s.base.Port > 65535 || s.base.Host == "" {
			s.ipErr = fmt.Errorf("%w: the base has no host and port", ErrRefused)
			return
		}
		ip, err := resolveLoopback(ctx, s.base.Host, s.cfg.LookupIP, s.cfg.Timeout)
		if err != nil {
			s.ipErr = err
			return
		}
		s.ip = ip
		port := fmt.Sprint(s.base.Port)
		pinned := net.JoinHostPort(ip.String(), port)
		dialer := &net.Dialer{Timeout: s.cfg.Timeout, Control: loopbackControl}
		tr := &http.Transport{
			// Never a proxy from the environment: the request would leave the
			// machine through it.
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if _, p, err := net.SplitHostPort(addr); err != nil || p != port {
					return nil, fmt.Errorf("%w: dial to another port", ErrRefused)
				}
				return dialer.DialContext(ctx, network, pinned)
			},
			ResponseHeaderTimeout:  s.cfg.Timeout,
			MaxResponseHeaderBytes: MaxHeaderBytes,
			DisableCompression:     true,
			DisableKeepAlives:      false,
			MaxIdleConns:           1,
			MaxConnsPerHost:        2,
			ForceAttemptHTTP2:      false,
		}
		s.client = &http.Client{
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Timeout:       s.cfg.Timeout,
		}
	})
	return s.ipErr
}

var methods = map[string]bool{
	"GET": true, "HEAD": true, "OPTIONS": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

// Send is a secassessapi.Sender: it sends one request and returns what came
// back, or an Answer with a failure word.
func (s *Sender) Send(ctx context.Context, r secassessapi.Request) secassessapi.Answer {
	if ctx.Err() != nil {
		return secassessapi.Answer{Failure: secassessapi.FailCancelled}
	}
	if !methods[r.Method] || !originRelative(r.Path) {
		return secassessapi.Answer{Failure: secassessapi.FailBadRequest}
	}
	if err := s.init(ctx); err != nil {
		if errors.Is(err, ErrRefused) {
			return secassessapi.Answer{Failure: secassessapi.FailBadRequest}
		}
		return secassessapi.Answer{Failure: secassessapi.FailUnreachable}
	}
	target := s.base.Origin + r.Path
	var body io.Reader
	hasBody := r.Body != "" && r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS"
	if hasBody {
		body = strings.NewReader(r.Body)
	}
	rctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	hr, err := http.NewRequestWithContext(rctx, r.Method, target, body)
	if err != nil {
		return secassessapi.Answer{Failure: secassessapi.FailBadRequest}
	}
	if !strings.EqualFold(hr.URL.Hostname(), s.base.Host) || hr.URL.Port() != fmt.Sprint(s.base.Port) || hr.URL.User != nil {
		return secassessapi.Answer{Failure: secassessapi.FailBadRequest}
	}
	hr.Header.Set("User-Agent", UserAgent)
	hr.Header.Set("Accept", "application/json, */*;q=0.5")
	reqHeaders := []secassessapi.Header{{N: "User-Agent", V: UserAgent}, {N: "Accept", V: "application/json, */*;q=0.5"}}
	if hasBody {
		hr.Header.Set("Content-Type", "application/json")
		reqHeaders = append(reqHeaders, secassessapi.Header{N: "Content-Type", V: "application/json"})
	}
	if r.Account != secassessapi.SlotNone {
		if s.cfg.Credential == nil {
			return secassessapi.Answer{Failure: secassessapi.FailBadRequest}
		}
		c, ok := s.cfg.Credential(r.Account)
		if !ok || c.Header == "" || c.Value == "" {
			return secassessapi.Answer{Failure: secassessapi.FailBadRequest}
		}
		hr.Header.Set(c.Header, c.Value)
		reqHeaders = append(reqHeaders, secassessapi.Header{N: c.Header, V: hiddenValue(c.Value)})
	}
	start := time.Now()
	res, err := s.client.Do(hr)
	ms := int(time.Since(start) / time.Millisecond)
	if err != nil {
		return secassessapi.Answer{ReqHeaders: reqHeaders, MS: ms, Failure: failureWord(ctx, err)}
	}
	defer func() { _ = res.Body.Close() }()
	raw, rerr := io.ReadAll(io.LimitReader(res.Body, int64(s.cfg.MaxBody)+1))
	if rerr != nil && len(raw) == 0 && r.Method != "HEAD" {
		return secassessapi.Answer{ReqHeaders: reqHeaders, MS: ms, Failure: failureWord(ctx, rerr)}
	}
	truncated := len(raw) > s.cfg.MaxBody
	if truncated {
		raw = raw[:s.cfg.MaxBody]
	}
	toks := s.tokens()
	text := strings.ToValidUTF8(string(raw), "�")
	text = hideTokens(text, toks)
	ans := secassessapi.Answer{
		Status: res.StatusCode, ReqHeaders: reqHeaders, Body: text, BodyBytes: len(raw), Truncated: truncated, MS: ms,
	}
	names := make([]string, 0, len(res.Header))
	for k := range res.Header {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range res.Header[k] {
			v = secassess.HiddenHeaderValue(k, v, nil)
			ans.Headers = append(ans.Headers, secassessapi.Header{N: k, V: hideTokens(strings.ToValidUTF8(v, "�"), toks)})
		}
	}
	return ans
}

// tokens lists every token the lookup knows, in each form it could turn up in
// an answer (raw, JSON-escaped, URL-escaped).
func (s *Sender) tokens() []string {
	if s.cfg.Credential == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(t string) {
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	for _, slot := range secassessapi.Slots() {
		c, ok := s.cfg.Credential(slot)
		if !ok || c.Token == "" {
			continue
		}
		add(c.Token)
		if b, err := json.Marshal(c.Token); err == nil && len(b) >= 2 {
			add(string(b[1 : len(b)-1]))
		}
		add(url.QueryEscape(c.Token))
		add(url.PathEscape(c.Token))
	}
	// Longest first, so a token that holds another is replaced whole.
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

func hideTokens(s string, toks []string) string {
	for _, t := range toks {
		if strings.Contains(s, t) {
			s = strings.ReplaceAll(s, t, hidden)
		}
	}
	return s
}

// hiddenValue is the stored form of a credential header's value: the scheme
// word of an Authorization value stays, the rest is hidden.
func hiddenValue(v string) string {
	if scheme, rest, ok := strings.Cut(v, " "); ok && rest != "" && len(scheme) <= 16 && !strings.ContainsAny(scheme, ":=;,") {
		return scheme + " [REDACTED]"
	}
	return "[REDACTED]"
}

// failureWord maps a transport error to a closed failure word.
func failureWord(ctx context.Context, err error) string {
	switch {
	case ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled):
		return secassessapi.FailCancelled
	case errors.Is(err, ErrRefused):
		return secassessapi.FailBadRequest
	case errors.Is(err, context.DeadlineExceeded):
		return secassessapi.FailTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return secassessapi.FailTimeout
	}
	return secassessapi.FailUnreachable
}

// originRelative reports whether p is a path the sender may send: it starts with
// one slash and holds no space, control character or backslash.
func originRelative(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || len(p) > 4096 || !utf8.ValidString(p) {
		return false
	}
	for _, r := range p {
		if r <= 0x20 || r == 0x7f || r == '\\' {
			return false
		}
	}
	return true
}

// resolveLoopback resolves host once and refuses unless every address is
// loopback; it returns the first IPv4 one, else the first.
func resolveLoopback(ctx context.Context, host string, lookup func(context.Context, string) ([]net.IP, error), timeout time.Duration) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsLoopback() {
			return nil, fmt.Errorf("%w: not a loopback address", ErrRefused)
		}
		return ip, nil
	}
	if lookup == nil {
		lookup = func(ctx context.Context, h string) ([]net.IP, error) {
			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, h)
			out := make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				out = append(out, a.IP)
			}
			return out, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, err := lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("secassessapinet.resolveLoopback: %w", err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: the host resolved to no address", ErrRefused)
	}
	for _, ip := range ips {
		if !ip.IsLoopback() {
			return nil, fmt.Errorf("%w: the host resolves to an address that is not loopback", ErrRefused)
		}
	}
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip, nil
		}
	}
	return ips[0], nil
}

// loopbackControl is the dialer's Control hook: TCP only, and the address being
// connected must be loopback.
func loopbackControl(network, address string, _ syscall.RawConn) error {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return fmt.Errorf("%w: not a TCP network", ErrRefused)
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: unparseable dial address", ErrRefused)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%w: not a loopback address", ErrRefused)
	}
	return nil
}
