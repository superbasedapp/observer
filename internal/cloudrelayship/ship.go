// Package cloudrelayship is the VM side of the sealed cloud-session relay
// (lane CCP-C; docs/cloud-sessions.md "Individual delivery through the sealed
// relay"): it implements the cloudsession.RelayShipper seam that the
// superbased Claude Code plugin's flush calls for the `relay` destination
// (lane CCP-A owns the destination row; cmd/observer/cloudsession_relay_ship.go
// assigns the seam).
//
// Ship seals the batch to the owner's node public key IN THE VM, before any
// byte leaves, and POSTs only the sealed frame to the relay's put route.
// There is no unsealed path: without a valid node key Ship sends nothing.
//
// Network posture (the cloudsessionnet rules, re-applied here): HTTPS only
// (plain http only to a loopback host, for tests), no user info, redirects
// never followed, every call time-boxed, the response read capped, the
// environment's proxy honoured with a proxy CONNECT refusal typed apart from
// the relay's own answer. The put token, when the VM holds one at all, goes
// only in the Authorization header and is never logged or returned in an
// error; the recommended setup holds it as a network secret the egress proxy
// injects, so the VM sends no Authorization at all.
//
// This package is a declared egress lane (tests/invariant/egress_lanes_test.go
// row cloud.session.relay; pinned by tests/invariant/cloudrelay_egress_test.go:
// only cmd/observer imports it, and the always-on daemon paths never link it).
package cloudrelayship

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/cloudsession"
)

// DefaultTimeout bounds one put; a flush runs inside a hook with its own
// timeout.
const DefaultTimeout = 20 * time.Second

const maxResponseBytes = 16 << 10

// ShipError is a put that did not land. It never carries the token, the key
// or the body.
type ShipError struct {
	// Status is the relay's HTTP status (0 when no response arrived).
	Status int
	// Code is the relay's refusal code (relay_token_invalid, relay_inbox_full,
	// ...), when it sent one.
	Code string
	// Retryable reports that a later flush may succeed (no response, 408,
	// 429, 5xx). A key, token or shape refusal is not.
	Retryable bool
	// NetworkBlocked: the VM's egress proxy refused CONNECT to the relay host
	// (the environment's network level does not allow it and no network
	// secret is set for it).
	NetworkBlocked bool
	// ConnectStatus is the proxy's CONNECT status when NetworkBlocked.
	ConnectStatus int
	// Host is the relay host.
	Host string
	// Reason is a short description.
	Reason string
}

func (e *ShipError) Error() string {
	switch {
	case e.NetworkBlocked:
		return fmt.Sprintf("cloudrelayship: the egress proxy refused CONNECT to %s (%d): allow the host or add the relay token as a network secret on it", e.Host, e.ConnectStatus)
	case e.Status != 0 && e.Code != "":
		return fmt.Sprintf("cloudrelayship: relay answered %d %s: %s", e.Status, e.Code, e.Reason)
	case e.Status != 0:
		return fmt.Sprintf("cloudrelayship: relay answered %d: %s", e.Status, e.Reason)
	}
	return "cloudrelayship: " + e.Reason
}

// Options tune a Shipper. The zero value is the production setting.
type Options struct {
	// Token is the put token when the environment cannot inject it (the
	// SBO_CLOUD_SESSION_RELAY_TOKEN fallback). Empty: no Authorization header
	// is sent and the egress proxy's network secret supplies it.
	Token string
	// AgentVersion goes in the User-Agent.
	AgentVersion string
	// Timeout overrides DefaultTimeout.
	Timeout time.Duration
	// Transport overrides the HTTP transport (tests).
	Transport http.RoundTripper
	// Proxy overrides the default transport's proxy selection (tests).
	Proxy func(*http.Request) (*url.URL, error)
	// Rand overrides the seal's randomness (tests); nil is crypto/rand.
	Rand io.Reader
}

// Shipper ships sealed batches to the relay.
type Shipper struct {
	opts   Options
	client *http.Client
	ua     string
}

type errConnectRefused struct{ status int }

func (e *errConnectRefused) Error() string {
	return fmt.Sprintf("egress proxy refused CONNECT (%d)", e.status)
}

// New returns a Shipper.
func New(opts Options) (*Shipper, error) {
	opts.Token = strings.TrimSpace(opts.Token)
	if opts.Token != "" {
		if _, err := cloudrelay.ParseToken(opts.Token); err != nil {
			return nil, errors.New("cloudrelayship: the relay token is not a relay token (sborl_...)")
		}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	transport := opts.Transport
	if transport == nil {
		proxy := opts.Proxy
		if proxy == nil {
			proxy = http.ProxyFromEnvironment
		}
		transport = &http.Transport{
			Proxy:                 proxy,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: timeout,
			MaxIdleConns:          1,
			OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, res *http.Response) error {
				if res.StatusCode != http.StatusOK {
					return &errConnectRefused{status: res.StatusCode}
				}
				return nil
			},
		}
	}
	ua := "superbased-observer-cloud-relay"
	if opts.AgentVersion != "" {
		ua += "/" + opts.AgentVersion
	}
	return &Shipper{
		opts: opts,
		ua:   ua,
		client: &http.Client{
			Timeout:       timeout,
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// PutURL resolves the relay's put endpoint from a relay base URL ("" means
// cloudsession.DefaultRelayURL) and checks it.
func PutURL(relayURL string) (string, string, error) {
	relayURL = strings.TrimRight(strings.TrimSpace(relayURL), "/")
	if relayURL == "" {
		relayURL = cloudsession.DefaultRelayURL
	}
	u, err := url.Parse(relayURL)
	if err != nil {
		return "", "", fmt.Errorf("cloudrelayship: relay URL: %w", err)
	}
	if u.User != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", "", errors.New("cloudrelayship: the relay URL must be an origin (scheme and host only)")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return "", "", errors.New("cloudrelayship: the relay URL must be https (plain http only to a loopback host)")
	}
	return u.Scheme + "://" + u.Host + cloudrelay.PutPath, u.Hostname(), nil
}

func isLoopback(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Ship is the relay destination's shipper: seal body to nodeKey, with the
// sender MAC tag made with senderMAC inside the seal, and put the frame on
// the relay at relayURL. body is the batch the flush would have sent to a
// destination (the org push envelope JSON, gzipped or not); it is gzipped
// here when it is not already, then sealed, so the relay sees only the frame.
// Nothing is sent when the key, the sender MAC secret or the URL is invalid.
// The sender MAC secret never leaves the VM.
func (s *Shipper) Ship(ctx context.Context, relayURL, nodeKey, senderMAC string, body []byte) error {
	if len(body) == 0 {
		return errors.New("cloudrelayship: empty batch")
	}
	endpoint, host, err := PutURL(relayURL)
	if err != nil {
		return err
	}
	keyID, err := cloudrelay.KeyIDOfPublic(nodeKey)
	if err != nil {
		return fmt.Errorf("cloudrelayship: %s: %w", cloudsession.EnvRelayKey, err)
	}
	mac, err := cloudrelay.ParseSenderMAC(senderMAC)
	if err != nil {
		return fmt.Errorf("cloudrelayship: %s: %w", cloudsession.EnvRelayMAC, err)
	}
	plain, err := gzipped(body)
	if err != nil {
		return err
	}
	frame, err := cloudrelay.Seal(s.opts.Rand, nodeKey, mac, plain)
	if err != nil {
		return fmt.Errorf("cloudrelayship: seal: %w", err)
	}
	if len(frame) > cloudrelay.MaxFrameBytes {
		return &ShipError{Host: host, Reason: fmt.Sprintf("sealed batch is %d bytes, over the relay's %d cap: split the batch", len(frame), cloudrelay.MaxFrameBytes)}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(frame))
	if err != nil {
		return fmt.Errorf("cloudrelayship: request: %w", err)
	}
	req.Header.Set("Content-Type", cloudrelay.FrameContentType)
	req.Header.Set(cloudrelay.HeaderKeyID, keyID)
	req.Header.Set("User-Agent", s.ua)
	if s.opts.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.opts.Token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		var refused *errConnectRefused
		if errors.As(err, &refused) {
			return &ShipError{NetworkBlocked: true, ConnectStatus: refused.status, Host: host, Reason: "network level blocks " + host}
		}
		var ue *url.Error
		reason := err.Error()
		if errors.As(err, &ue) {
			reason = ue.Op + ": " + ue.Err.Error()
		}
		return &ShipError{Retryable: true, Host: host, Reason: "no response: " + reason}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	var refusal struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	_ = json.Unmarshal(raw, &refusal)
	reason := refusal.Error
	if reason == "" {
		reason = http.StatusText(resp.StatusCode)
	}
	return &ShipError{
		Host: host, Status: resp.StatusCode, Code: refusal.Code,
		Retryable: retryable(resp.StatusCode), Reason: reason,
	}
}

// retryable: no answer is retryable; 408, 5xx and a rate or full-inbox 429
// are; every key, token or shape refusal is not.
func retryable(status int) bool {
	switch {
	case status == http.StatusRequestTimeout, status == http.StatusTooManyRequests:
		return true
	case status >= 500:
		return true
	}
	return false
}

// gzipped returns body gzipped, or body itself when it already is.
func gzipped(body []byte) ([]byte, error) {
	if len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b {
		return body, nil
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(body); err != nil {
		return nil, fmt.Errorf("cloudrelayship: gzip: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("cloudrelayship: gzip: %w", err)
	}
	return buf.Bytes(), nil
}
