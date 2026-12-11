package cloudclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

// View tokens on the telemetry lane: this install mints a read-only,
// expiring, revocable token that lets a browser show the person their own
// usage telemetry on the server's /me/telemetry/ page (this install only,
// or its linked machines). Minting, listing and revoking each carry the
// telemetry token and a device-key proof, so only this machine can make or
// end its tokens. The server keeps only a hash of each token.

// TelemetryViewFeature is the /v1/telemetry/config feature that says the
// server serves view tokens.
const TelemetryViewFeature = "view"

// TelemetryViewToken is one view token as the server lists it (never the
// token itself).
type TelemetryViewToken struct {
	ID         string     `json:"id"`
	InstallID  string     `json:"install_id"`
	Scope      string     `json:"scope"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Status     string     `json:"status"`
}

// TelemetryViewTokens is the server's list for this install.
type TelemetryViewTokens struct {
	InstallID string               `json:"install_id"`
	Tokens    []TelemetryViewToken `json:"tokens"`
	ViewPath  string               `json:"view_path"`
}

// TelemetryViewMint is a freshly made token: Token is returned this once.
type TelemetryViewMint struct {
	Token    string             `json:"token"`
	Info     TelemetryViewToken `json:"info"`
	ViewPath string             `json:"view_path"`
}

// ViewTokenCreate mints a view token. scope is "install" or "group"; ttl
// 0 lets the server choose (24 hours).
func (c *TelemetryClient) ViewTokenCreate(ctx context.Context, scope string, ttl time.Duration) (TelemetryViewMint, error) {
	body, _ := json.Marshal(map[string]any{"scope": scope, "ttl_seconds": int64(ttl / time.Second)})
	var out TelemetryViewMint
	err := c.authed(ctx, http.MethodPost, "/v1/telemetry/view-tokens", body, map[string]string{"Content-Type": "application/json"}, &out)
	return out, err
}

// ViewTokenList lists this install's view tokens.
func (c *TelemetryClient) ViewTokenList(ctx context.Context) (TelemetryViewTokens, error) {
	var out TelemetryViewTokens
	err := c.authed(ctx, http.MethodGet, "/v1/telemetry/view-tokens", nil, nil, &out)
	return out, err
}

// ViewTokenRevoke revokes the token with id, or every live one when id is "".
func (c *TelemetryClient) ViewTokenRevoke(ctx context.Context, id string) (int, error) {
	path := "/v1/telemetry/view-tokens"
	if id != "" {
		path += "/" + url.PathEscape(id)
	}
	var out struct {
		Revoked int `json:"revoked"`
	}
	err := c.authed(ctx, http.MethodDelete, path, nil, nil, &out)
	return out.Revoked, err
}
