// Package cloudrelayclient is the node's pull lane of the sealed cloud-session
// relay (lane CCP-C; docs/cloud-sessions.md "Individual delivery through the
// sealed relay"; egress lane cloud.session.relaypull in
// tests/invariant/egress_lanes_test.go, ledger CCPLUG-3).
//
// It speaks the relay's node routes on the Observer Cloud API (/v1/relay/*):
// register the node's relay key, read the inbox status, turn the relay off,
// pull sealed frames and ack them (the ack deletes them on the relay). It
// holds its own HTTP client (HTTPS only, plain http only to a loopback host;
// no redirects; time-boxed; response bodies capped) but NO credential: every
// request is signed by an injected Signer, which internal/cloudgateway
// supplies from the cloud device credential (bearer + proof of possession).
// Only internal/cloudgateway imports this package, and only behind the
// relay's consent gate (tests/invariant/cloudrelay_egress_test.go); the
// always-on daemon paths never link it.
package cloudrelayclient

import (
	"bytes"
	"context"
	"encoding/base64"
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
)

// Routes, relative to the cloud base URL.
const (
	pathInbox = "/v1/relay/inbox"
	pathPull  = "/v1/relay/pull"
	pathAck   = "/v1/relay/ack"
)

// DefaultTimeout bounds one call.
const DefaultTimeout = 60 * time.Second

// maxSmallResponse caps every answer but a pull.
const maxSmallResponse = 64 << 10

// maxPullResponse caps a pull's answer: the frames' byte budget, base64, with
// room for the JSON around it.
const maxPullResponse = cloudrelay.MaxPullBytes/3*4 + cloudrelay.MaxFrameBytes/3*4 + (1 << 20)

// Signer attaches the device credential to one request.
type Signer interface {
	SignRequest(req *http.Request, body []byte) error
}

// APIError is a non-2xx answer from the relay routes. It never carries a
// credential.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("cloudrelayclient: relay answered %d %s: %s", e.Status, e.Code, e.Message)
}

// TokenRejected reports the 401 the cloud API answers for a bearer it will
// not honour, the one refusal a token re-exchange can fix.
func (e *APIError) TokenRejected(code string) bool {
	return e.Status == http.StatusUnauthorized && e.Code == code
}

// Client calls the relay's node routes.
type Client struct {
	base   string
	signer Signer
	http   *http.Client
}

// Options tune New.
type Options struct {
	// HTTPClient overrides the client (tests). Production builds one with no
	// redirects and DefaultTimeout.
	HTTPClient *http.Client
}

// New returns a Client for the cloud base URL.
func New(baseURL string, signer Signer, opts Options) (*Client, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, errors.New("cloudrelayclient: the cloud base URL must be an absolute URL with a host and no user info")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return nil, errors.New("cloudrelayclient: the cloud base URL must be https (plain http only to a loopback host)")
	}
	if signer == nil {
		return nil, errors.New("cloudrelayclient: a signer is required")
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: DefaultTimeout}
	} else {
		cp := *hc
		hc = &cp
	}
	// Never follow a redirect: it would carry the bearer and proof elsewhere.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{base: baseURL, signer: signer, http: hc}, nil
}

func isLoopback(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) do(ctx context.Context, method, path string, in any, max int64, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return fmt.Errorf("cloudrelayclient: encode: %w", err)
		}
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return fmt.Errorf("cloudrelayclient: request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := c.signer.SignRequest(req, body); err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("cloudrelayclient: %s: %w", ue.Op, ue.Err)
		}
		return fmt.Errorf("cloudrelayclient: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return fmt.Errorf("cloudrelayclient: read: %w", err)
	}
	if int64(len(raw)) > max {
		return errors.New("cloudrelayclient: the relay's answer exceeds the size cap")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Code  string `json:"code"`
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return &APIError{Status: resp.StatusCode, Code: e.Code, Message: e.Error}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("cloudrelayclient: decode: %w", err)
	}
	return nil
}

// Inbox is the relay's view of the account's inbox.
type Inbox struct {
	Active          bool   `json:"active"`
	KeyID           string `json:"key_id"`
	ConsentVersion  string `json:"consent_version"`
	CreatedAt       string `json:"created_at"`
	TokenExpiresAt  string `json:"token_expires_at"`
	LastPutAt       string `json:"last_put_at"`
	PutCount        int64  `json:"put_count"`
	PendingFrames   int64  `json:"pending_frames"`
	PendingBytes    int64  `json:"pending_bytes"`
	OldestPendingAt string `json:"oldest_pending_at"`
	RetentionSecs   int64  `json:"retention_seconds"`
}

// Registration is the answer to Register. Token is shown once.
type Registration struct {
	Inbox         Inbox  `json:"inbox"`
	Token         string `json:"token"`
	DroppedFrames int64  `json:"dropped_frames"`
	PutPath       string `json:"put_path"`
}

// Register registers publicKey under consentVersion and returns the put
// token. It replaces any earlier registration.
func (c *Client) Register(ctx context.Context, publicKey, consentVersion string) (Registration, error) {
	var out Registration
	err := c.do(ctx, http.MethodPut, pathInbox, map[string]string{"public_key": publicKey, "consent_version": consentVersion}, maxSmallResponse, &out)
	if err != nil {
		return Registration{}, err
	}
	if _, err := cloudrelay.ParseToken(out.Token); err != nil {
		return Registration{}, errors.New("cloudrelayclient: the relay answered without a valid relay token")
	}
	return out, nil
}

// Status reads the inbox.
func (c *Client) Status(ctx context.Context) (Inbox, error) {
	var out Inbox
	return out, c.do(ctx, http.MethodGet, pathInbox, nil, maxSmallResponse, &out)
}

// RevokeResult is the answer to Revoke.
type RevokeResult struct {
	Revoked       bool  `json:"revoked"`
	DeletedFrames int64 `json:"deleted_frames"`
}

// Revoke turns the relay off: the token stops working and every waiting
// frame is deleted.
func (c *Client) Revoke(ctx context.Context) (RevokeResult, error) {
	var out RevokeResult
	return out, c.do(ctx, http.MethodDelete, pathInbox, nil, maxSmallResponse, &out)
}

// Frame is one pulled sealed frame.
type Frame struct {
	FrameID    string
	KeyID      string
	Ciphertext []byte
	CreatedAt  time.Time
}

// RegisteredElsewhere reports the relay's answer that its active inbox is
// another key than the one the node named (another computer on the account
// turned the relay on, or a newer key replaced this one; finding D1).
func RegisteredElsewhere(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusConflict && ae.Code == cloudrelay.CodeRegisteredElsewhere
}

// Pull leases up to max waiting frames of the node's key keyID. The relay
// serves no other key's frames and answers 409 relay_registered_elsewhere
// when its active inbox is another key (RegisteredElsewhere).
func (c *Client) Pull(ctx context.Context, keyID string, max int) ([]Frame, error) {
	if !cloudrelay.ValidKeyID(keyID) {
		return nil, errors.New("cloudrelayclient: pull needs the node's relay key id")
	}
	var out struct {
		Frames []struct {
			FrameID    string `json:"frame_id"`
			KeyID      string `json:"key_id"`
			Ciphertext string `json:"ciphertext"`
			CreatedAt  string `json:"created_at"`
		} `json:"frames"`
	}
	if err := c.do(ctx, http.MethodPost, pathPull, map[string]any{"max": max, "key_id": keyID}, maxPullResponse, &out); err != nil {
		return nil, err
	}
	frames := make([]Frame, 0, len(out.Frames))
	for _, f := range out.Frames {
		ct, err := base64.StdEncoding.DecodeString(f.Ciphertext)
		if err != nil {
			return nil, fmt.Errorf("cloudrelayclient: frame %s: ciphertext is not base64", f.FrameID)
		}
		at, _ := time.Parse(time.RFC3339, f.CreatedAt)
		frames = append(frames, Frame{FrameID: f.FrameID, KeyID: f.KeyID, Ciphertext: ct, CreatedAt: at})
	}
	return frames, nil
}

// Ack deletes the named frames of the node's key keyID on the relay (a frame
// filed under another key is never deleted).
func (c *Client) Ack(ctx context.Context, keyID string, ids []string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	if !cloudrelay.ValidKeyID(keyID) {
		return 0, errors.New("cloudrelayclient: ack needs the node's relay key id")
	}
	var total int64
	for start := 0; start < len(ids); start += cloudrelay.MaxAckIDs {
		end := start + cloudrelay.MaxAckIDs
		if end > len(ids) {
			end = len(ids)
		}
		var out struct {
			Deleted int64 `json:"deleted"`
		}
		if err := c.do(ctx, http.MethodPost, pathAck, map[string]any{"frame_ids": ids[start:end], "key_id": keyID}, maxSmallResponse, &out); err != nil {
			return total, err
		}
		total += out.Deleted
	}
	return total, nil
}
