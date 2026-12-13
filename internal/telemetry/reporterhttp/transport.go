package reporterhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// httpClient is the package-default transport client; tests inject their
// own via Transport.Client.
var httpClient = &http.Client{Timeout: 30 * time.Second}

// Transport posts envelopes to the central ingest. Endpoint comes from the
// resolved config; token from the install-token file.
type Transport struct {
	// Endpoint is the ingest base URL (no trailing slash).
	Endpoint string
	// Token is the bearer install token ("" only before registration).
	Token string
	// Client overrides the HTTP client (tests).
	Client *http.Client
}

// Send builds the gzip JSON body for one envelope (telemetry.EncodeEnvelope)
// and posts it. It returns the server's ack so the caller can advance its
// watermark, and maps HTTP failure modes onto the closed error vocabulary
// (plan §D3).
func (t *Transport) Send(ctx context.Context, env *contract.Envelope) (*telemetry.IngestResponse, error) {
	wire, err := telemetry.EncodeEnvelope(env)
	if err != nil {
		return nil, fmt.Errorf("reporterhttp.Send: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.Endpoint+"/v1/ingest", bytes.NewReader(wire))
	if err != nil {
		return nil, fmt.Errorf("reporterhttp.Send: request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	if t.Token != "" {
		req.Header.Set("Authorization", "Bearer "+t.Token)
	}
	client := t.Client
	if client == nil {
		client = httpClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reporterhttp.Send: post: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("reporterhttp.Send: body: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		var acc telemetry.IngestResponse
		if err := json.Unmarshal(body, &acc); err != nil {
			return nil, fmt.Errorf("reporterhttp.Send: ack decode: %w", err)
		}
		return &acc, nil
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, fmt.Errorf("reporterhttp.Send: %w (http 429)", contract.ErrRateLimited)
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, fmt.Errorf("reporterhttp.Send: %w (http 401)", contract.ErrInstallRevoked)
	case resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("reporterhttp.Send: %w: %w (http 403)", telemetry.ErrServerStop, contract.ErrConsentMissing)
	case resp.StatusCode == http.StatusGone:
		return nil, fmt.Errorf("reporterhttp.Send: %w (http 410)", telemetry.ErrServerStop)
	case resp.StatusCode >= 400 && resp.StatusCode < 500:
		// Schema rejections (bad_json, bad_schema) are permanent for this
		// batch — the caller drops it rather than retrying forever.
		return nil, fmt.Errorf("reporterhttp.Send: %w (http %d: %s)", contract.ErrBadSchema, resp.StatusCode, truncateErr(body))
	default:
		return nil, fmt.Errorf("reporterhttp.Send: server error http %d: %s", resp.StatusCode, truncateErr(body))
	}
}

// truncateErr bounds a server error body for the local log only (never
// uploaded anywhere).
func truncateErr(b []byte) string {
	if len(b) > 200 {
		return string(b[:200]) + "…"
	}
	return string(b)
}
