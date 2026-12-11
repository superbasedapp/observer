package orgclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// The org's AI gateway as the model route for an agent in a hosted
// sandbox box (SandHold phase 3, docs/sandbox-sandhold-org.md "The AI
// gateway route"). Four agent routes on the server the node is enrolled
// with, over the enrolment bearer; no new host and no new egress lane
// (the org client lane already reaches this server).

// SandboxGatewayRoute is the org's answer to "is the gateway route offered
// to me". Offered false carries a Code and a Why the node shows as is.
type SandboxGatewayRoute struct {
	Offered       bool              `json:"offered"`
	Code          string            `json:"code"`
	Why           string            `json:"why,omitempty"`
	GatewayURL    string            `json:"gateway_url,omitempty"`
	Upstreams     map[string]string `json:"upstreams,omitempty"`
	AdmittedCIDRs []string          `json:"admitted_cidrs,omitempty"`
}

// SandboxGatewayMint is a mint request: one run, one member, one tool.
type SandboxGatewayMint struct {
	RunID      string `json:"run_id"`
	Machine    string `json:"machine"`
	Tool       string `json:"tool"`
	Provider   string `json:"provider"`
	TTLSeconds int64  `json:"ttl_seconds"`
}

// SandboxGatewayKey is a minted per-run key. Key is the secret: the caller
// hands it to the sandbox node's create-time credentials and drops it. It
// is never written anywhere by this package, and String and GoString
// redact it so a stray %v cannot print it.
type SandboxGatewayKey struct {
	Key        string `json:"key"`
	KeyID      string `json:"key_id"`
	ExpiresAt  string `json:"expires_at"`
	GatewayURL string `json:"gateway_url"`
	Upstream   string `json:"upstream"`
}

// String redacts the key.
func (k SandboxGatewayKey) String() string {
	return fmt.Sprintf("sandbox gateway key %s (expires %s, upstream %s)", k.KeyID, k.ExpiresAt, k.Upstream)
}

// GoString redacts the key.
func (k SandboxGatewayKey) GoString() string { return k.String() }

// SandboxGatewayRefusal is a refusal the org server answered with a code
// and a plain message.
type SandboxGatewayRefusal struct {
	Status  int
	Code    string
	Message string
}

func (r *SandboxGatewayRefusal) Error() string {
	if r.Message == "" {
		return fmt.Sprintf("the org refused the sandbox gateway call (%d %s)", r.Status, r.Code)
	}
	return r.Message
}

// ErrSandboxGatewayNotServed means the org server does not serve the
// sandbox gateway routes (an older server, or one built without the AI
// gateway).
var ErrSandboxGatewayNotServed = errors.New("orgclient: the org server does not offer the sandbox gateway route")

// sandboxGatewayMaxAnswer caps an answer.
const sandboxGatewayMaxAnswer = 64 << 10

// SandboxGatewayRoute asks the org whether the gateway route is offered to
// the enrolled member.
func (c *Client) SandboxGatewayRoute(ctx context.Context) (SandboxGatewayRoute, error) {
	var out SandboxGatewayRoute
	err := c.sandboxGatewayDo(ctx, http.MethodGet, "/api/agent/ai-gateway/sandbox-route", nil, &out)
	return out, err
}

// MintSandboxGatewayKey mints one run's key.
func (c *Client) MintSandboxGatewayKey(ctx context.Context, req SandboxGatewayMint) (SandboxGatewayKey, error) {
	var out SandboxGatewayKey
	err := c.sandboxGatewayDo(ctx, http.MethodPost, "/api/agent/ai-gateway/sandbox-keys", req, &out)
	return out, err
}

// RenewSandboxGatewayKey extends a run key to ttlSeconds from the run's
// start (bounded by the org); it returns the new expiry.
func (c *Client) RenewSandboxGatewayKey(ctx context.Context, keyID string, ttlSeconds int64) (string, error) {
	var out struct {
		ExpiresAt string `json:"expires_at"`
	}
	err := c.sandboxGatewayDo(ctx, http.MethodPost,
		"/api/agent/ai-gateway/sandbox-keys/"+url.PathEscape(keyID)+"/renew",
		map[string]int64{"ttl_seconds": ttlSeconds}, &out)
	return out.ExpiresAt, err
}

// RevokeSandboxGatewayKey revokes a run key. reason is "run_settled" or
// "node_requested". A key already revoked or unknown answers nil.
func (c *Client) RevokeSandboxGatewayKey(ctx context.Context, keyID, reason string) error {
	err := c.sandboxGatewayDo(ctx, http.MethodPost,
		"/api/agent/ai-gateway/sandbox-keys/"+url.PathEscape(keyID)+"/revoke",
		map[string]string{"reason": reason}, nil)
	var r *SandboxGatewayRefusal
	if errors.As(err, &r) && r.Status == http.StatusNotFound && r.Code == "not_found" {
		return nil
	}
	return err
}

func (c *Client) sandboxGatewayDo(ctx context.Context, method, route string, body, out any) error {
	enr, err := c.store.LoadEnrolment(ctx)
	if err != nil {
		return fmt.Errorf("orgclient.sandboxgateway: enrolment: %w", err)
	}
	if enr == nil {
		return ErrNotEnrolled
	}
	bearer, err := c.bearers.LoadBearer()
	if errors.Is(err, ErrNoSecret) {
		return ErrNotEnrolled
	}
	if err != nil {
		return fmt.Errorf("orgclient.sandboxgateway: load bearer: %w", err)
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("orgclient.sandboxgateway: encode: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(enr.OrgServerURL, "/")+route, rd)
	if err != nil {
		return fmt.Errorf("orgclient.sandboxgateway: new request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	c.noteRenewalFromResponse(RenewalPathOther, resp, err)
	if err != nil {
		return fmt.Errorf("orgclient.sandboxgateway %s: %w", route, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, sandboxGatewayMaxAnswer+1))
	if len(raw) > sandboxGatewayMaxAnswer {
		return fmt.Errorf("orgclient.sandboxgateway %s: the answer is over %d bytes", route, sandboxGatewayMaxAnswer)
	}
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		if out == nil || len(raw) == 0 {
			return nil
		}
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("orgclient.sandboxgateway %s: decode the answer", route)
		}
		return nil
	case resp.StatusCode == http.StatusUnauthorized:
		return fmt.Errorf("orgclient.sandboxgateway %s: %w", route, ErrAuthFailed)
	}
	var e struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &e) != nil || e.Code == "" {
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
			return ErrSandboxGatewayNotServed
		}
		return fmt.Errorf("orgclient.sandboxgateway %s: server returned %d", route, resp.StatusCode)
	}
	return &SandboxGatewayRefusal{Status: resp.StatusCode, Code: e.Code, Message: e.Message}
}
