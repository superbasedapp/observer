package orgclient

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
)

// The AI gateway admin calls (lane AIGW-D): `observer aigateway` and its MCP
// tools set up the organization's AI gateway from this machine. They reach
// the existing admin routes under /api/org/ai-gateway/ on the ONE org
// server this machine is enrolled with, over this package's client (the
// org.client egress lane; no new lane). The org server gates those routes by
// a dashboard session or an organization admin API token carrying
// admin:aigateway; this machine's enrolment bearer is not accepted there,
// so the caller hands in the admin API token it read (from stdin, a file,
// an environment variable or the keychain, never argv) and this file only
// attaches it. Neither the token nor a body is ever logged.

// AIGatewayAdminPathPrefix is the only path prefix AIGatewayAdmin calls.
const AIGatewayAdminPathPrefix = "/api/org/ai-gateway/"

// maxAIGatewayAdminBody bounds the org's answer to one admin call.
const maxAIGatewayAdminBody = 1 << 20

// maxAIGatewayAdminRequest bounds a request body (a model policy document
// is the largest).
const maxAIGatewayAdminRequest = 256 << 10

// AIGatewayAdminReply is one admin call's status and bounded body.
type AIGatewayAdminReply struct {
	Status int
	Body   []byte
}

// OrgTarget is the organization this machine is signed in to, as the
// enrolment record names it.
type OrgTarget struct {
	OrgID   string
	OrgName string
	URL     string
	UserID  string
}

// SignedInOrg reads the enrolment record: the org server's address and the
// member this machine is signed in as. ErrNotEnrolled when there is none.
func (c *Client) SignedInOrg(ctx context.Context) (OrgTarget, error) {
	enr, err := c.store.LoadEnrolment(ctx)
	if err != nil {
		return OrgTarget{}, fmt.Errorf("orgclient.SignedInOrg: load enrolment: %w", err)
	}
	if enr == nil || strings.TrimSpace(enr.OrgServerURL) == "" {
		return OrgTarget{}, ErrNotEnrolled
	}
	return OrgTarget{OrgID: enr.OrgID, OrgName: enr.OrgName, URL: strings.TrimRight(enr.OrgServerURL, "/"), UserID: enr.UserID}, nil
}

// AIGatewayAdmin performs one AI gateway admin call on the enrolled org
// server: method on path (which must sit under AIGatewayAdminPathPrefix
// with no dot segment, query or fragment), with body as JSON (nil: none),
// authorized by the admin API token. Any status is returned to the caller
// with the bounded body; only a transport failure is an error.
func (c *Client) AIGatewayAdmin(ctx context.Context, token, method, path string, body []byte) (AIGatewayAdminReply, error) {
	if err := checkAIGatewayAdminPath(path); err != nil {
		return AIGatewayAdminReply{}, err
	}
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete:
	default:
		return AIGatewayAdminReply{}, fmt.Errorf("orgclient.AIGatewayAdmin: method %q is not an admin call", method)
	}
	if strings.TrimSpace(token) == "" {
		return AIGatewayAdminReply{}, errors.New("orgclient.AIGatewayAdmin: no admin API token")
	}
	if len(body) > maxAIGatewayAdminRequest {
		return AIGatewayAdminReply{}, fmt.Errorf("orgclient.AIGatewayAdmin: the request body is larger than %d bytes", maxAIGatewayAdminRequest)
	}
	org, err := c.SignedInOrg(ctx)
	if err != nil {
		return AIGatewayAdminReply{}, err
	}
	if err := checkAIGatewayAdminTransport(org.URL); err != nil {
		return AIGatewayAdminReply{}, err
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, org.URL+path, rd)
	if err != nil {
		return AIGatewayAdminReply{}, fmt.Errorf("orgclient.AIGatewayAdmin: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := noRedirectClient(c.httpClient).Do(req)
	if err != nil {
		// The URL error names the org server's address and the path, never
		// the header.
		return AIGatewayAdminReply{}, fmt.Errorf("orgclient.AIGatewayAdmin: %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		// Never followed: a 307 or 308 would replay the body (a provider key)
		// and the Authorization header could survive a same-host or
		// subdomain hop, https to http included.
		return AIGatewayAdminReply{}, fmt.Errorf("orgclient.AIGatewayAdmin: the org server answered %s %s with a redirect (%d); it was not followed and nothing was sent on", method, path, resp.StatusCode)
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxAIGatewayAdminBody+1))
	if err != nil {
		return AIGatewayAdminReply{}, fmt.Errorf("orgclient.AIGatewayAdmin: read: %w", err)
	}
	if len(out) > maxAIGatewayAdminBody {
		return AIGatewayAdminReply{}, fmt.Errorf("orgclient.AIGatewayAdmin: the answer to %s %s is larger than %d bytes", method, path, maxAIGatewayAdminBody)
	}
	return AIGatewayAdminReply{Status: resp.StatusCode, Body: out}, nil
}

// checkAIGatewayAdminPath keeps AIGatewayAdmin to the AI gateway admin
// routes: the prefix, then plain path segments.
func checkAIGatewayAdminPath(p string) error {
	rest, ok := strings.CutPrefix(p, AIGatewayAdminPathPrefix)
	if !ok || rest == "" || strings.ContainsAny(p, "?#\\%") {
		return fmt.Errorf("orgclient.AIGatewayAdmin: path %q is not an AI gateway admin route", p)
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("orgclient.AIGatewayAdmin: path %q is not an AI gateway admin route", p)
		}
	}
	return nil
}

// noRedirectClient is base with redirects refused: the first response,
// whatever its status, is the answer. base itself is not changed (it is the
// push loop's client too).
func noRedirectClient(base *http.Client) *http.Client {
	c := *base
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// checkAIGatewayAdminTransport refuses to send the admin token in the clear:
// the org server's address must be https, or plain http only to this
// machine (a loopback host, as a local org server in a test kit uses).
func checkAIGatewayAdminTransport(orgURL string) error {
	u, err := url.Parse(orgURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("orgclient.AIGatewayAdmin: the enrolment's org server address is not a URL")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if strings.EqualFold(h, "localhost") {
			return nil
		}
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("orgclient.AIGatewayAdmin: the org server address %s is plain http to a host that is not this machine; the admin API token is not sent in the clear (enrol over https)", u.Scheme+"://"+u.Host)
	default:
		return fmt.Errorf("orgclient.AIGatewayAdmin: the org server address has scheme %q; only https is used for the admin API token", u.Scheme)
	}
}
