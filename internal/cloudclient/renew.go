package cloudclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudcred"
	"github.com/marmutapp/superbased-observer/internal/cloudsignin"
)

// renew.go is the node half of the browser-connected sign-in's renewal
// (RELAY-LT-1, docs/cloud-intelligence.md "Sign-in kinds and renewal",
// docs/security.md CLOUD-RENEW-1).
//
// A machine signed in through the connect flow (`observer connect`, or the
// dashboard's "Connect this machine") holds an API token and NO WorkOS
// material, so the WorkOS re-exchange the self-heal used to rely on can never
// run for it. Renew is its renewal: POST /v1/auth/renew with the stored
// (usually expired) token as the bearer and a fresh proof of possession by
// the device key bound to it. The hosted side answers a fresh token of the
// same lifetime, or a refusal this file maps onto a closed cloudsignin.Ended
// reason, recorded beside the token so every surface (status, the dashboard,
// the relay gate) says the same thing and nothing retries a dead sign-in.
//
// It also owns the sign-in record writes for every sign-in path (Exchange,
// the connect poll and Renew), so the record has one writer.

// pathRenew is the renewal route, relative to the cloud base URL.
const pathRenew = "/v1/auth/renew"

// renewResponse is the 200 body of a renewal: the exchange body plus the
// renewal terms.
type renewResponse struct {
	APIToken         string `json:"api_token"`
	ExpiresAt        string `json:"expires_at"`
	DeviceID         string `json:"device_id"`
	Renewable        bool   `json:"renewable"`
	RenewIdleSeconds int64  `json:"renew_idle_seconds"`
}

// SignInEndedError is a sign-in that cannot be renewed on this machine any
// more. errors.Is(err, ErrSignInExpired) is true, so every caller that keeps
// an item queued across an expired sign-in keeps doing so, but the message
// names the real reason and the real recovery: a browser-connected machine is
// never told to run `observer cloud login` (RELAY-LT-1). It deliberately does
// not wrap the HTTP refusal that revealed it, so a 403 never reads as a
// rejection of the item that happened to hit it.
type SignInEndedError struct {
	// Kind is the sign-in that ended.
	Kind cloudsignin.Kind
	// Reason is why; EndedNone for a renewal that failed without a
	// definitive refusal (the cloud unreachable, rate limited, or another
	// process's renewal not seen in time).
	Reason cloudsignin.Ended
	// Detail is extra context for the message ("" when none).
	Detail string
}

// Error implements error.
func (e *SignInEndedError) Error() string {
	var b strings.Builder
	b.WriteString("cloudclient: sign-in expired")
	if t := e.Reason.Text(); t != "" {
		b.WriteString(": ")
		b.WriteString(t)
	} else if e.Reason != cloudsignin.EndedNone {
		b.WriteString(": ")
		b.WriteString(string(e.Reason))
	}
	if e.Detail != "" {
		b.WriteString(" (")
		b.WriteString(e.Detail)
		b.WriteString(")")
	}
	b.WriteString(" - ")
	b.WriteString(cloudsignin.Recovery(e.Kind))
	return b.String()
}

// Is makes a SignInEndedError match ErrSignInExpired.
func (e *SignInEndedError) Is(target error) bool { return target == ErrSignInExpired }

// errRenewTransient marks a renewal failure that ends nothing: the next
// process may try again.
var errRenewTransient = errors.New("cloudclient: renewal did not complete")

// errRenewAlreadyRenewed is the hosted side saying another process renewed
// this token first (409 token_already_renewed).
var errRenewAlreadyRenewed = errors.New("cloudclient: the token was already renewed by another process")

// renewRefusal maps one hosted refusal of a renewal onto its meaning.
type renewRefusal struct {
	status int
	code   string // "" matches any code at this status
	ended  cloudsignin.Ended
	// keep records the reason beside the token, so later processes fail
	// fast without asking again. False for a reason that a cloud roll can
	// change (the route absent on a cloud released before renewal).
	keep bool
	// sentinel is returned instead of a reason (ended == EndedNone).
	sentinel error
}

// renewRefusals is the closed table of renewal answers, walked top down. Only
// a row with a reason ends the sign-in; everything else is transient.
var renewRefusals = []renewRefusal{
	{status: http.StatusForbidden, code: "device_revoked", ended: cloudsignin.EndedMachineDisconnected, keep: true},
	{status: http.StatusForbidden, code: "account_suspended", ended: cloudsignin.EndedAccountSuspended, keep: true},
	{status: http.StatusForbidden, code: "account_closed", ended: cloudsignin.EndedAccountClosed, keep: true},
	{status: http.StatusForbidden, code: "renewal_idle_expired", ended: cloudsignin.EndedIdle, keep: true},
	{status: http.StatusForbidden, code: "sign_in_revoked", ended: cloudsignin.EndedSignedOut, keep: true},
	{status: http.StatusForbidden, code: "renewal_not_offered", ended: cloudsignin.EndedNotRenewable, keep: true},
	{status: http.StatusUnauthorized, code: "renewal_token_unknown", ended: cloudsignin.EndedSignedOut, keep: true},
	{status: http.StatusConflict, code: "token_already_renewed", sentinel: errRenewAlreadyRenewed},
	// A cloud released before renewal existed has no such route.
	{status: http.StatusNotFound, ended: cloudsignin.EndedNotRenewable},
	{status: http.StatusMethodNotAllowed, ended: cloudsignin.EndedNotRenewable},
}

// classifyRenewError maps a failed renewal call onto its reason (and
// whether to keep it), the already-renewed sentinel, or errRenewTransient.
func classifyRenewError(err error) (cloudsignin.Ended, bool, error) {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return cloudsignin.EndedNone, false, fmt.Errorf("%w: %w", errRenewTransient, err)
	}
	code := apiErrorCode(apiErr.Body)
	for _, r := range renewRefusals {
		if r.status != apiErr.StatusCode || (r.code != "" && r.code != code) {
			continue
		}
		if r.sentinel != nil {
			return cloudsignin.EndedNone, false, r.sentinel
		}
		return r.ended, r.keep, nil
	}
	return cloudsignin.EndedNone, false, fmt.Errorf("%w: the cloud answered %d %s", errRenewTransient, apiErr.StatusCode, code)
}

// apiErrorCode reads the `code` of a JSON error body ("" when there is none).
func apiErrorCode(body string) string {
	var b struct {
		Code string `json:"code"`
	}
	if json.Unmarshal([]byte(body), &b) != nil {
		return ""
	}
	return b.Code
}

// Renew renews this machine's browser-connected sign-in through POST
// /v1/auth/renew: the stored API token as the bearer (expired is fine) and a
// fresh device-key proof bound to it. On success the fresh token replaces the
// stored one and the record is updated. A definitive refusal is recorded
// (the record's Ended) and returned as a *SignInEndedError; the route absent
// on an older cloud is a *SignInEndedError that is not recorded; anything else
// wraps errRenewTransient (renewSignIn reports it as a transient
// *SignInEndedError).
func (c *Client) Renew(ctx context.Context) error {
	// used is the token this renewal presents (buildAuthed reads the same
	// stored token); a refusal is recorded against it only.
	used, _ := c.cred.LoadAPIToken()
	raw, err := c.sendRetryable(ctx, nil, func(int) (*http.Request, error) {
		return c.buildAuthed(ctx, http.MethodPost, pathRenew, nil, nil)
	})
	if err != nil {
		if errors.Is(err, ErrNotAuthenticated) {
			return err
		}
		ended, keep, cerr := classifyRenewError(err)
		switch {
		case ended != cloudsignin.EndedNone && keep:
			return &SignInEndedError{Kind: c.endSignIn(ended, used), Reason: ended}
		case ended != cloudsignin.EndedNone:
			return &SignInEndedError{Kind: c.recordedKind(), Reason: ended}
		}
		return cerr
	}
	var rr renewResponse
	if err := json.Unmarshal(raw, &rr); err != nil {
		return fmt.Errorf("%w: decode response: %w", errRenewTransient, err)
	}
	if strings.TrimSpace(rr.APIToken) == "" {
		return fmt.Errorf("%w: the cloud returned an empty api_token", errRenewTransient)
	}
	if err := c.cred.SaveAPIToken(rr.APIToken); err != nil {
		return fmt.Errorf("cloudclient.Renew: store token: %w", err)
	}
	c.recordSignIn(rr.APIToken, cloudsignin.Record{
		Kind:             cloudsignin.KindBrowserConnect,
		ExpiresAt:        parseExpiry(rr.ExpiresAt),
		Renewable:        rr.Renewable,
		RenewIdleSeconds: rr.RenewIdleSeconds,
	})
	return nil
}

// parseExpiry reads an RFC 3339 expiry ("" or malformed is the zero time:
// the record then says the expiry is unknown, never a guess).
func parseExpiry(s string) time.Time {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(s))
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// recordStore is the credential store's sign-in record seam, or nil when
// the store keeps none (a caller's own fake).
func (c *Client) recordStore() cloudcred.SignInRecordStore {
	rs, _ := c.cred.(cloudcred.SignInRecordStore)
	return rs
}

// recordSignIn replaces the sign-in record, bound to token (the API token
// stored beside it). The record is a note for the status surfaces, never a
// credential, so a failure to write it is logged and does not fail the
// sign-in that already stored its token: a record left from an earlier token
// is never read as this one's (cloudsignin.Record.BelongsTo).
func (c *Client) recordSignIn(token string, r cloudsignin.Record) {
	rs := c.recordStore()
	if rs == nil {
		return
	}
	r.TokenFP = cloudsignin.TokenFingerprint(token)
	raw, err := cloudsignin.Encode(r)
	if err == nil {
		err = rs.SaveSignInRecord(raw)
	}
	if err != nil {
		c.log.Warn("cloudclient: could not record the sign-in kind; status may read it as unknown", "err", err)
	}
}

// SignInRecord returns the sign-in record of the stored API token. ok is
// false when none is stored, it cannot be read, or it describes another
// token (the honest unknown).
func (c *Client) SignInRecord() (cloudsignin.Record, bool) {
	return loadSignInRecord(c.cred)
}

// loadSignInRecord reads the record from cred, only when it belongs to the
// stored API token.
func loadSignInRecord(cred cloudcred.Store) (cloudsignin.Record, bool) {
	rs, _ := cred.(cloudcred.SignInRecordStore)
	if rs == nil {
		return cloudsignin.Record{}, false
	}
	token, err := cred.LoadAPIToken()
	if err != nil {
		return cloudsignin.Record{}, false
	}
	raw, err := rs.LoadSignInRecord()
	if err != nil {
		return cloudsignin.Record{}, false
	}
	r, err := cloudsignin.Decode(raw)
	if err != nil || !r.BelongsTo(token) {
		return cloudsignin.Record{}, false
	}
	return r, true
}

// LoadSignInRecord reads the sign-in record kept in cred, for a caller that
// inspects local state without building a Client (which would create a
// device key). ok is false when none is stored, or it describes a token
// other than the stored one.
func LoadSignInRecord(cred cloudcred.Store) (cloudsignin.Record, bool) {
	return loadSignInRecord(cred)
}

// endSignIn records that the sign-in of the token used ended for reason, and
// returns its kind. It writes only while used is still the stored token: a
// refusal for an older token (one a parallel process or a new sign-in
// replaced meanwhile) never ends the sign-in that replaced it. A machine with
// no record (signed in by an older Observer) gets one, of unknown kind, so
// the reason still reaches every surface.
func (c *Client) endSignIn(reason cloudsignin.Ended, used string) cloudsignin.Kind {
	r, _ := c.SignInRecord()
	if cur, err := c.cred.LoadAPIToken(); err != nil || used == "" || cur != used {
		return r.Kind
	}
	r.Ended, r.EndedAt = reason, c.clock().UTC()
	c.recordSignIn(used, r)
	return r.Kind
}

// signInKind is the kind of sign-in Exchange performs: the broker's own
// answer when it has one (the WorkOS broker, the dev stub), else unknown.
func (c *Client) signInKind() cloudsignin.Kind {
	if k, ok := c.broker.(interface{ SignInKind() cloudsignin.Kind }); ok {
		return k.SignInKind()
	}
	return cloudsignin.KindUnknown
}

// renewWaitTotal and renewWaitStep bound how long a process whose renewal
// lost the race to another process waits for that process to store the
// fresh token.
const (
	renewWaitTotal = 5 * time.Second
	renewWaitStep  = 250 * time.Millisecond
)

// waitForOtherRenewal polls the stored token until it differs from used (a
// parallel `observer cloud` process stored its renewal), or the wait ends.
func (c *Client) waitForOtherRenewal(ctx context.Context, used string) bool {
	// Counted steps, not the injected clock: a test clock stands still.
	for step := time.Duration(0); ; step += renewWaitStep {
		if cur, err := c.cred.LoadAPIToken(); err == nil && cur != used {
			return true
		}
		if step >= renewWaitTotal {
			return false
		}
		if err := sleep(ctx, renewWaitStep); err != nil {
			return false
		}
	}
}

// renewSignIn is the device-key leg of the self-heal: Renew, treating the
// already-renewed answer as "another process holds the fresh token" (wait
// for it). It returns nil when a fresh token is stored.
func (c *Client) renewSignIn(ctx context.Context, used string) error {
	err := c.Renew(ctx)
	if errors.Is(err, errRenewAlreadyRenewed) {
		if c.waitForOtherRenewal(ctx, used) {
			return nil
		}
		return &SignInEndedError{Kind: c.recordedKind(), Detail: "another Observer process renewed the sign-in but its new token was not stored in time; try again"}
	}
	var ended *SignInEndedError
	if errors.As(err, &ended) || err == nil || errors.Is(err, ErrNotAuthenticated) {
		return err
	}
	return &SignInEndedError{Kind: c.recordedKind(), Detail: err.Error()}
}

// recordedKind is the stored record's kind (unknown when none).
func (c *Client) recordedKind() cloudsignin.Kind {
	r, _ := c.SignInRecord()
	return r.Kind
}

// clearWorkOSRefresh removes WorkOS refresh material from the credential
// store, when the store can (cloudcred.WorkOSRefreshClearer). A failure is
// logged: the recorded browser-connected kind already keeps the heal off the
// WorkOS path.
func (c *Client) clearWorkOSRefresh() {
	cl, ok := c.cred.(cloudcred.WorkOSRefreshClearer)
	if !ok {
		return
	}
	if err := cl.ClearWorkOSRefresh(); err != nil {
		c.log.Warn("cloudclient: could not remove the earlier WorkOS sign-in after a browser sign-in", "err", err)
	}
}
