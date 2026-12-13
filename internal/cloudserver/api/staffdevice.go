package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// The staff device login (L3, 2026-12-06; RFC 8628 shaped, the house pattern
// of SandHold's control/internal/api/device.go): the staff console's writes
// from a CLI (`observer-cloud staff login`), attributed to a named staff
// member who approved with a NEW passkey assertion.
//
//	CLI    POST /staff/auth/device/code            pre-session, per-IP and per-network
//	                                               limited, bounded live count:
//	                                               device_code (secret), user_code
//	staff  GET  /staff/api/device/pending           who is asking (address, client, same network)
//	staff  POST /staff/api/device/approve/begin     {user_code[, confirm_code]}: assertion
//	                                               options for a ceremony bound to THIS
//	                                               grant and member; from another network
//	                                               the approver types the code too
//	staff  POST /staff/api/device/approve/finish    {user_code, credential}: verified
//	                                               assertion by the signed-in member's own
//	                                               passkey; approves, logs device.approved
//	staff  POST /staff/api/device/deny              {user_code}: refuses, logs device.denied
//	CLI    POST /staff/auth/device/token           {device_code}: the staff session and its
//	                                               CSRF token, ONCE
//
// What stops an attacker:
//   - Phishing (someone starts a login and sends the code): the approval page
//     shows the asking address, the client name and whether it is the
//     approver's own network; from another network the approver must type
//     the code their own terminal shows (a link carries the code, so the
//     page cannot approve from it alone); the approval needs the approver's
//     passkey (user verification required) in a ceremony bound to that one
//     grant;
//     the session is the approver's own (their role, their name on every
//     staff_actions row), lives at most as long as a browser session from
//     the same assertion, and is revocable (sign-out; revoking the passkey).
//   - A stolen browser session (no passkey at hand): it can list a pending
//     code but cannot approve: finish verifies a NEW assertion, and the
//     credential must belong to the session's staff member.
//   - Another staff member's passkey: refused (wrong_staff_member, logged).
//   - A device session approving more device logins: refused (only a browser
//     session approves), so a device credential cannot copy itself.
//   - Replay of a device code: the session is minted at the first collection
//     in the same transaction that stamps the grant collected; every later
//     poll is invalid_grant.
//   - Guessing user codes: 20^8 codes, at most store.StaffDeviceMaxLive live,
//     lookups only for signed-in staff under the per-member budget.
//   - Flooding: the code route is limited per IP (the staff surface's
//     anonymous budget) and per network, with a global live bound high enough
//     (store.StaffDeviceMaxLive) that a few networks cannot hold every slot
//     and lock staff out of the CLI.

// staffDeviceStore is the store seam of the device login. The production
// store implements it; a store that does not answers the routes
// not_available (the route-level fakes of the older staff tests).
type staffDeviceStore interface {
	StartStaffDeviceGrant(ctx context.Context, in store.StartStaffDeviceInput) error
	StaffDeviceGrantByUserCode(ctx context.Context, userCode string, now time.Time) (store.StaffDeviceGrant, error)
	BeginStaffDeviceApproval(ctx context.Context, userCode, staffID, rawCeremony string, challenge []byte, now time.Time) (store.StaffDeviceGrant, error)
	ApproveStaffDeviceGrant(ctx context.Context, in store.ApproveStaffDeviceInput) (store.StaffDeviceGrant, error)
	DenyStaffDeviceGrant(ctx context.Context, userCode, staffID string, now time.Time) (store.StaffDeviceGrant, error)
	CollectStaffDeviceGrant(ctx context.Context, in store.CollectStaffDeviceInput) (store.StaffDeviceSession, error)
}

const (
	// staffDeviceGrantType is RFC 8628's grant type.
	staffDeviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"
	// staffUserCodeAlphabet has no vowels (no words) and no letters that
	// read like digits (the F003 CHECK).
	staffUserCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
	// staffDeviceMethod is the session method a collected grant mints.
	staffDeviceMethod = staffauth.MethodDevice
)

// staffDeviceLimiter limits code starts per network: 6 a minute, a burst of 3
// (the SandHold numbers). Staff are few; nothing legitimate starts more.
type staffDeviceLimiter struct {
	mu sync.Mutex
	m  map[string]*staffDeviceBucket
}

type staffDeviceBucket struct {
	tokens float64
	at     time.Time
}

// staffDeviceLimiterKeys bounds the networks the limiter tracks.
const staffDeviceLimiterKeys = 10000

func (l *staffDeviceLimiter) allow(key string, now time.Time) bool {
	const perMinute, burst = 6.0, 3.0
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*staffDeviceBucket{}
	}
	b, ok := l.m[key]
	if !ok {
		if len(l.m) >= staffDeviceLimiterKeys {
			// Drop the buckets that have refilled: a full bucket is the
			// same as no bucket, so nothing is forgotten. Wiping the whole
			// map (the old rule) let a spray of new networks reset a
			// throttled one. When every tracked network is still spending,
			// a new one waits for a bucket to refill.
			for k, v := range l.m {
				if v.tokens+now.Sub(v.at).Minutes()*perMinute >= burst {
					delete(l.m, k)
				}
			}
			if len(l.m) >= staffDeviceLimiterKeys {
				return false
			}
		}
		b = &staffDeviceBucket{tokens: burst, at: now}
		l.m[key] = b
	}
	b.tokens += now.Sub(b.at).Minutes() * perMinute
	if b.tokens > burst {
		b.tokens = burst
	}
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// staffDevice returns the device login seam, or answers 501 and false.
func (s *Server) staffDevice(w http.ResponseWriter) (staffDeviceStore, bool) {
	ds, ok := s.staff.db.(staffDeviceStore)
	if !ok || s.staff.db == nil {
		writeErr(w, http.StatusNotImplemented, "not_available", "this staff console has no device login")
		return nil, false
	}
	return ds, true
}

// staffNetworkOf is what the start limits count against: the address, or an
// IPv6 address's /64.
func staffNetworkOf(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	p, err := addr.Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

// newStaffUserCode returns 8 letters as XXXX-XXXX.
func newStaffUserCode() (string, error) {
	out := make([]byte, 0, 9)
	buf := make([]byte, 1)
	limit := byte(256 - 256%len(staffUserCodeAlphabet))
	for len(out) < 9 {
		if len(out) == 4 {
			out = append(out, '-')
			continue
		}
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		if buf[0] >= limit {
			continue
		}
		out = append(out, staffUserCodeAlphabet[int(buf[0])%len(staffUserCodeAlphabet)])
	}
	return string(out), nil
}

// normStaffUserCode accepts what a person typed (any case, with or without
// the dash or spaces) and returns the stored form, or "".
func normStaffUserCode(in string) string {
	var b strings.Builder
	for _, c := range strings.ToUpper(in) {
		switch {
		case c == '-' || c == ' ':
		case strings.ContainsRune(staffUserCodeAlphabet, c):
			b.WriteRune(c)
		default:
			return ""
		}
	}
	if b.Len() != 8 {
		return ""
	}
	v := b.String()
	return v[:4] + "-" + v[4:]
}

// cleanStaffClient keeps what a CLI calls itself to printable ASCII, at most
// 60 characters, since the approving staff member reads it.
func cleanStaffClient(in string) string {
	in = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, in)
	in = strings.TrimSpace(in)
	if len(in) > 60 {
		in = strings.TrimSpace(in[:60])
	}
	if in == "" {
		in = "a command-line tool"
	}
	return in
}

// staffDeviceHash is the stored form of a device code.
func staffDeviceHash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// staffDeviceErr writes an OAuth error (RFC 6749 section 5.2) with the
// console's no-store header.
func staffDeviceErr(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

// staffDeviceParams reads a JSON object of strings or a form (what RFC 8628
// clients send), at most 8 KiB.
func staffDeviceParams(w http.ResponseWriter, r *http.Request) (map[string]string, bool) {
	out := map[string]string{}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			staffDeviceErr(w, http.StatusBadRequest, "invalid_request", "the form body could not be read")
			return nil, false
		}
		for k := range r.PostForm {
			out[k] = r.PostForm.Get(k)
		}
		return out, true
	}
	if err := json.NewDecoder(r.Body).Decode(&out); err != nil && !errors.Is(err, io.EOF) {
		staffDeviceErr(w, http.StatusBadRequest, "invalid_request", "the body must be a JSON object of strings, or a form")
		return nil, false
	}
	return out, true
}

// staffDeviceVerifyURL is the console page where a staff member approves.
func (s *Server) staffDeviceVerifyURL() string {
	return s.staff.origin + "/staff/device"
}

// handleStaffDeviceCode starts a sign-in (pre-session).
func (s *Server) handleStaffDeviceCode(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.staffDevice(w)
	if !ok {
		return
	}
	now := s.now()
	ip, err := rateLimitKey(r)
	if err != nil {
		staffDeviceErr(w, http.StatusBadRequest, "invalid_request", "could not determine the client address")
		return
	}
	network := staffNetworkOf(ip)
	if !s.staff.deviceCodes.allow(network, now) {
		w.Header().Set("Retry-After", "20")
		staffDeviceErr(w, http.StatusTooManyRequests, "slow_down", "too many staff sign-ins started from this address; wait a moment")
		return
	}
	in, ok := staffDeviceParams(w, r)
	if !ok {
		return
	}
	secret, err := s.staffToken()
	if err != nil {
		staffDeviceErr(w, http.StatusInternalServerError, "server_error", "could not mint a device code")
		return
	}
	g := store.StartStaffDeviceInput{
		DeviceHash: staffDeviceHash(secret), Client: cleanStaffClient(in["client_id"]),
		Remote: ip, Network: network, Now: now,
	}
	for range 5 {
		if g.UserCode, err = newStaffUserCode(); err != nil {
			break
		}
		if err = ds.StartStaffDeviceGrant(r.Context(), g); !errors.Is(err, store.ErrStaffDeviceCodeTaken) {
			break
		}
	}
	switch {
	case err == nil:
	case errors.Is(err, store.ErrStaffDeviceBusy):
		w.Header().Set("Retry-After", "60")
		staffDeviceErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "too many staff sign-ins are waiting; try again in a minute")
		return
	case errors.Is(err, store.ErrStaffDeviceNetworkBusy):
		w.Header().Set("Retry-After", "60")
		staffDeviceErr(w, http.StatusTooManyRequests, "slow_down", "too many staff sign-ins from your network are waiting; approve or refuse them in the staff console, or wait 10 minutes")
		return
	default:
		s.log.Error("cloudserver/api: staff device code", "err", err)
		staffDeviceErr(w, http.StatusInternalServerError, "server_error", "could not start the sign-in")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code":               secret,
		"user_code":                 g.UserCode,
		"verification_uri":          s.staffDeviceVerifyURL(),
		"verification_uri_complete": s.staffDeviceVerifyURL() + "?code=" + g.UserCode,
		"expires_in":                int(store.StaffDeviceTTL / time.Second),
		"interval":                  int(store.StaffDeviceInterval / time.Second),
	})
}

// handleStaffDeviceToken is the CLI's poll (pre-session): the staff session,
// once.
func (s *Server) handleStaffDeviceToken(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.staffDevice(w)
	if !ok {
		return
	}
	in, ok := staffDeviceParams(w, r)
	if !ok {
		return
	}
	if gt := in["grant_type"]; gt != "" && gt != staffDeviceGrantType {
		staffDeviceErr(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be "+staffDeviceGrantType)
		return
	}
	if in["device_code"] == "" {
		staffDeviceErr(w, http.StatusBadRequest, "invalid_request", "device_code is required")
		return
	}
	from, _ := rateLimitKey(r)
	sess, err := ds.CollectStaffDeviceGrant(r.Context(), store.CollectStaffDeviceInput{
		DeviceHash: staffDeviceHash(in["device_code"]), CollectedFrom: from,
		TTL: s.staff.sessionTTL, IdleTTL: s.staff.idleTTL, Now: s.now(),
	})
	switch {
	case err == nil:
	case errors.Is(err, store.ErrStaffDevicePending):
		staffDeviceErr(w, http.StatusBadRequest, "authorization_pending", "waiting for a staff member to approve in the staff console")
		return
	case errors.Is(err, store.ErrStaffDeviceSlowDown):
		staffDeviceErr(w, http.StatusBadRequest, "slow_down", "asking too often; wait the interval between tries")
		return
	case errors.Is(err, store.ErrStaffDeviceDenied):
		staffDeviceErr(w, http.StatusBadRequest, "access_denied", "the sign-in was refused, or the approving staff member or passkey is no longer valid")
		return
	case errors.Is(err, store.ErrStaffDeviceExpired):
		staffDeviceErr(w, http.StatusBadRequest, "expired_token", "the sign-in was not approved and collected in time; start again")
		return
	case errors.Is(err, store.ErrStaffDeviceCollected), errors.Is(err, store.ErrNotFound):
		staffDeviceErr(w, http.StatusBadRequest, "invalid_grant", "unknown or already completed sign-in; start again")
		return
	default:
		s.log.Error("cloudserver/api: staff device token", "err", err)
		staffDeviceErr(w, http.StatusInternalServerError, "server_error", "could not complete the sign-in")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session":      sess.RawSession,
		"cookie_name":  s.staffCookieName(),
		"csrf_token":   sess.RawCSRF,
		"csrf_header":  headerStaffCSRF,
		"staff_id":     sess.StaffID,
		"display_name": sess.DisplayName,
		"role":         sess.Role,
		"method":       staffDeviceMethod,
		"asserted_at":  sess.AssertedAt.UTC().Format(time.RFC3339),
		"fresh_until":  sess.AssertedAt.Add(staffauth.FreshAssertionWindow).UTC().Format(time.RFC3339),
		"expires_at":   sess.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

// staffDeviceApprover admits a browser staff session (a device session
// cannot approve another device login). staffAuth already refuses a device
// session on these routes (the table's ActionApproveDevice row is browser
// only); this is the handlers' own check of the same rule.
func staffDeviceApprover(w http.ResponseWriter, r *http.Request) (staffPrincipal, bool) {
	p, _ := staffPrincipalFrom(r.Context())
	if p.Method == staffDeviceMethod {
		writeErr(w, http.StatusForbidden, "device_session", "a device sign-in cannot approve another one; approve it in the staff console in your browser")
		return p, false
	}
	return p, true
}

// staffDeviceView is what the approving staff member sees before deciding.
func staffDeviceView(g store.StaffDeviceGrant, r *http.Request, p staffPrincipal) map[string]any {
	ip, _ := rateLimitKey(r)
	return map[string]any{
		"user_code":      g.UserCode,
		"client":         g.Client,
		"requested_from": g.Remote,
		"requested_at":   g.CreatedAt.UTC().Format(time.RFC3339),
		"expires_at":     g.ExpiresAt.UTC().Format(time.RFC3339),
		"same_network":   g.Network == staffNetworkOf(ip),
		// Who would be signed in: the approver, with their role.
		"staff_id":     p.StaffID,
		"display_name": p.DisplayName,
		"role":         p.Role,
	}
}

func (s *Server) handleStaffDevicePending(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.staffDevice(w)
	if !ok {
		return
	}
	p, ok := staffDeviceApprover(w, r)
	if !ok {
		return
	}
	code := normStaffUserCode(r.URL.Query().Get("user_code"))
	if code == "" {
		writeErr(w, http.StatusBadRequest, "bad_code", "a code is 8 letters, like BCDF-GHJK")
		return
	}
	g, err := ds.StaffDeviceGrantByUserCode(r.Context(), code, s.now())
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "no sign-in is waiting with that code (codes last 10 minutes and work once)")
		return
	}
	if err != nil {
		s.log.Error("cloudserver/api: staff device pending", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not read the sign-in")
		return
	}
	writeJSON(w, http.StatusOK, staffDeviceView(g, r, p))
}

// staffDeviceCodeBody is the approve/begin and deny body.
type staffDeviceCodeBody struct {
	UserCode string `json:"user_code"`
	// ConfirmCode is the code the approver typed from their own terminal.
	// approve/begin requires it when the sign-in was asked from another
	// network than the approver's (fork review CLD-1): a link someone sent
	// carries the code, so the page cannot approve from the link alone.
	ConfirmCode string          `json:"confirm_code,omitempty"`
	Credential  json.RawMessage `json:"credential,omitempty"`
}

func readStaffDeviceBody(w http.ResponseWriter, r *http.Request, needCredential bool) (staffDeviceCodeBody, string, bool) {
	var body staffDeviceCodeBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, staffauth.MaxResponseBytes+4096)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return body, "", false
	}
	code := normStaffUserCode(body.UserCode)
	if code == "" {
		writeErr(w, http.StatusBadRequest, "bad_code", "a code is 8 letters, like BCDF-GHJK")
		return body, "", false
	}
	if needCredential && len(body.Credential) == 0 {
		writeErr(w, http.StatusBadRequest, "bad_request", "a credential is required")
		return body, "", false
	}
	return body, code, true
}

// staffDeviceConfirmed answers false (and writes the refusal) when the
// waiting sign-in code was asked from another network than the approver's
// and confirm, the code the approver typed, is not that code. A sign-in from
// the approver's own network needs no typed code. A code that is not waiting
// is not_found, as the pending view answers it.
func (s *Server) staffDeviceConfirmed(w http.ResponseWriter, r *http.Request, ds staffDeviceStore, code, confirm string, now time.Time) bool {
	g, err := ds.StaffDeviceGrantByUserCode(r.Context(), code, now)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "no sign-in is waiting with that code (codes last 10 minutes and work once)")
		return false
	}
	if err != nil {
		s.log.Error("cloudserver/api: staff device confirm", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not read the sign-in")
		return false
	}
	ip, _ := rateLimitKey(r)
	if g.Network == staffNetworkOf(ip) {
		return true
	}
	if typed := normStaffUserCode(confirm); typed == "" || typed != g.UserCode {
		writeErr(w, http.StatusBadRequest, "confirm_code", "this sign-in was asked from another network: type the code your own terminal shows to approve it")
		return false
	}
	return true
}

func (s *Server) handleStaffDeviceApproveBegin(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.staffDevice(w)
	if !ok || !s.staffWebAuthnReady(w) {
		return
	}
	p, ok := staffDeviceApprover(w, r)
	if !ok {
		return
	}
	body, code, ok := readStaffDeviceBody(w, r, false)
	if !ok {
		return
	}
	now := s.now()
	if !s.staffDeviceConfirmed(w, r, ds, code, body.ConfirmCode, now) {
		return
	}
	var g store.StaffDeviceGrant
	challenge, ok := s.startStaffCeremony(w, now, func(raw string, challenge []byte) error {
		var err error
		g, err = ds.BeginStaffDeviceApproval(r.Context(), code, p.StaffID, raw, challenge, now)
		return err
	})
	if !ok {
		return
	}
	opts := staffauth.NewRequestOptions(staffauth.AssertionCeremony{
		RPID: s.staff.rpID, Origin: s.staff.origin, Challenge: challenge,
	}, staffWebAuthnTimeout)
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": opts, "grant": staffDeviceView(g, r, p)})
}

func (s *Server) handleStaffDeviceApproveFinish(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.staffDevice(w)
	if !ok || !s.staffWebAuthnReady(w) {
		return
	}
	p, ok := staffDeviceApprover(w, r)
	if !ok {
		return
	}
	body, code, ok := readStaffDeviceBody(w, r, true)
	if !ok {
		return
	}
	now := s.now()
	rawCeremony := ""
	if c, err := r.Cookie(s.staffCeremonyCookieName()); err == nil {
		rawCeremony = c.Value
	}
	cer, ok := s.staffCeremonyFromCookie(w, r, store.StaffCeremonyAssert, now)
	if !ok {
		return
	}
	refuse := func() {
		writeErr(w, http.StatusUnauthorized, "webauthn_failed", "the passkey assertion did not verify")
	}
	credID, err := staffauth.CredentialID(body.Credential)
	if err != nil {
		refuse()
		return
	}
	stored, user, err := s.staff.db.StaffCredentialForAssertion(r.Context(), credID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("cloudserver/api: staff device credential", "err", err)
		}
		refuse()
		return
	}
	got, err := s.staff.verifier.VerifyAssertion(staffauth.AssertionCeremony{
		RPID: s.staff.rpID, Origin: s.staff.origin, Challenge: cer.Challenge,
	}, stored, body.Credential)
	if err != nil {
		refuse()
		return
	}
	// The passkey must be the signed-in staff member's own: a device login
	// is approved for oneself, never on another member's credential.
	if user.StaffID != p.StaffID {
		if err := s.staff.db.RecordStaffRefusal(r.Context(), p.StaffID, staffauth.ActionApproveDevice, "wrong_staff_member", now); err != nil {
			s.log.Warn("cloudserver/api: staff refusal log", "err", err)
		}
		writeErr(w, http.StatusForbidden, "wrong_staff_member", "that passkey belongs to another staff member; approve with your own")
		return
	}
	if err := staffauth.CheckSignCount(stored.SignCount, got.SignCount); err != nil {
		s.log.Warn("cloudserver/api: staff passkey counter did not increase", "staff_id", user.StaffID)
		refuse()
		return
	}
	g, err := ds.ApproveStaffDeviceGrant(r.Context(), store.ApproveStaffDeviceInput{
		UserCode: code, StaffID: p.StaffID, RawCeremony: rawCeremony, CredentialID: stored.ID,
		StoredSignCount: stored.SignCount, NewSignCount: got.SignCount, Now: now,
	})
	switch {
	case err == nil:
	case errors.Is(err, store.ErrStaffCredentialStale):
		refuse()
		return
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "no sign-in is waiting with that code for this approval; start the approval again")
		return
	default:
		s.log.Error("cloudserver/api: staff device approve", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not approve the sign-in")
		return
	}
	out := staffDeviceView(g, r, p)
	out["status"] = "approved"
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleStaffDeviceDeny(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.staffDevice(w)
	if !ok {
		return
	}
	p, ok := staffDeviceApprover(w, r)
	if !ok {
		return
	}
	_, code, ok := readStaffDeviceBody(w, r, false)
	if !ok {
		return
	}
	g, err := ds.DenyStaffDeviceGrant(r.Context(), code, p.StaffID, s.now())
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "no sign-in is waiting with that code")
		return
	}
	if err != nil {
		s.log.Error("cloudserver/api: staff device deny", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not refuse the sign-in")
		return
	}
	out := staffDeviceView(g, r, p)
	out["status"] = "denied"
	writeJSON(w, http.StatusOK, out)
}
