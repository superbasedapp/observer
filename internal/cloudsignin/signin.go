package cloudsignin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Kind is how this machine signed in.
type Kind string

// The sign-in kinds. KindUnknown is a sign-in stored before records existed
// (an older Observer): it is reported honestly as unknown, never guessed.
const (
	KindUnknown        Kind = ""
	KindWorkOS         Kind = "workos"
	KindBrowserConnect Kind = "browser_connect"
	KindDevToken       Kind = "dev_token"
)

// Ended is why a sign-in ended: the hosted service definitively refused to
// renew it. The empty value means it has not ended. Only a definitive
// refusal is ever recorded; a transport fault, a 5xx or a rate limit never
// ends a sign-in.
type Ended string

// The closed set of reasons a sign-in ends.
const (
	EndedNone Ended = ""
	// EndedMachineDisconnected: the machine was disconnected (its device
	// revoked) in the superbased portal.
	EndedMachineDisconnected Ended = "machine_disconnected"
	// EndedAccountSuspended: the account is suspended.
	EndedAccountSuspended Ended = "account_suspended"
	// EndedAccountClosed: the account is closed or deleted.
	EndedAccountClosed Ended = "account_closed"
	// EndedIdle: the machine went unused past the renewal idle limit.
	EndedIdle Ended = "idle_expired"
	// EndedSignedOut: the sign-in was revoked (a sign-out elsewhere, or the
	// cloud no longer knows the token).
	EndedSignedOut Ended = "signed_out"
	// EndedNotRenewable: the cloud does not renew this sign-in (a sign-in it
	// did not deliver through the browser, or a cloud too old to renew).
	EndedNotRenewable Ended = "not_renewable"
)

// endedText is each reason in plain words, for the CLI and the dashboard.
var endedText = map[Ended]string{
	EndedMachineDisconnected: "this machine was disconnected from your superbased account",
	EndedAccountSuspended:    "your superbased account is suspended",
	EndedAccountClosed:       "your superbased account is closed",
	EndedIdle:                "this machine was not used for longer than the sign-in idle limit",
	EndedSignedOut:           "the sign-in was revoked",
	EndedNotRenewable:        "this superbased cloud does not renew this sign-in",
}

// Text is the reason in plain words ("" for EndedNone or an unknown value).
func (e Ended) Text() string { return endedText[e] }

// Known reports whether e is a reason this package defines (EndedNone
// included). A record carrying an unknown reason (written by a newer
// Observer) is still treated as ended.
func (e Ended) Known() bool {
	if e == EndedNone {
		return true
	}
	_, ok := endedText[e]
	return ok
}

// Record is the non-secret note kept beside the API token. It is written at
// every sign-in and renewal and never holds a credential.
type Record struct {
	Kind Kind `json:"kind"`
	// ExpiresAt is the stored API token's expiry, as the cloud stated it.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	// Renewable is true when the cloud said it renews this sign-in through
	// the device key (a browser-connected sign-in from a cloud that offers
	// POST /v1/auth/renew).
	Renewable bool `json:"renewable,omitempty"`
	// RenewIdleSeconds is the cloud's idle limit: a token that expired longer
	// ago than this is not renewed. Zero means the cloud did not say.
	RenewIdleSeconds int64 `json:"renew_idle_seconds,omitempty"`
	// TokenFP fingerprints the API token this record describes
	// (TokenFingerprint). A record is read only beside that token, so a
	// record left from an earlier sign-in (an Ended written for an old
	// token, or a write that failed at the next sign-in) can never end the
	// sign-in that replaced it.
	TokenFP string `json:"token_fp,omitempty"`
	// Ended and EndedAt are set once a renewal was definitively refused.
	Ended   Ended     `json:"ended,omitempty"`
	EndedAt time.Time `json:"ended_at,omitzero"`
}

// TokenFingerprint is a short, one-way fingerprint of an API token: enough
// to tell this sign-in's token from another, never enough to use it.
func TokenFingerprint(token string) string {
	sum := sha256.Sum256([]byte("sbo-sign-in-record-v1:" + token))
	return hex.EncodeToString(sum[:8])
}

// BelongsTo reports whether the record describes token. A record without a
// fingerprint belongs to no token.
func (r Record) BelongsTo(token string) bool {
	return r.TokenFP != "" && token != "" && r.TokenFP == TokenFingerprint(token)
}

// maxRecordBytes bounds a stored record before it is decoded.
const maxRecordBytes = 4096

// Encode serialises r for the credential store.
func Encode(r Record) (string, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("cloudsignin.Encode: %w", err)
	}
	return string(b), nil
}

// ErrMalformedRecord means a stored record could not be read. Callers treat
// it as "no record" (the honest unknown), never as a sign-in state.
var ErrMalformedRecord = errors.New("cloudsignin: malformed sign-in record")

// Decode parses a stored record.
func Decode(raw string) (Record, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxRecordBytes {
		return Record{}, ErrMalformedRecord
	}
	var r Record
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return Record{}, fmt.Errorf("%w: %w", ErrMalformedRecord, err)
	}
	return r, nil
}

// IdleLimit is the record's idle limit as a duration (zero when not stated).
func (r Record) IdleLimit() time.Duration {
	if r.RenewIdleSeconds <= 0 {
		return 0
	}
	return time.Duration(r.RenewIdleSeconds) * time.Second
}

// RenewableUntil is the last moment the cloud would renew the stored token:
// its expiry plus the idle limit. Zero when either is unknown.
func (r Record) RenewableUntil() time.Time {
	if r.ExpiresAt.IsZero() || r.IdleLimit() <= 0 {
		return time.Time{}
	}
	return r.ExpiresAt.Add(r.IdleLimit())
}

// State is the headline of a sign-in.
type State string

// The sign-in states.
const (
	StateSignedOut State = "signed_out"
	StateSignedIn  State = "signed_in"
	// StateExpired: a credential is stored but it is expired and cannot be
	// renewed; the person has to sign in again.
	StateExpired State = "expired"
)

// Renews says whether the sign-in renews itself.
type Renews string

// The renewal answers.
const (
	RenewsYes     Renews = "yes"
	RenewsNo      Renews = "no"
	RenewsUnknown Renews = "unknown"
)

// Facts are the local, no-network inputs Derive reads.
type Facts struct {
	APITokenPresent      bool
	WorkOSRefreshPresent bool
	// Record is the stored record; RecordPresent is false when none is
	// stored (or it could not be read).
	Record        Record
	RecordPresent bool
	Now           time.Time
}

// View is the derived sign-in state every surface shows.
type View struct {
	State State
	Kind  Kind
	// Renews says whether an expired token renews itself.
	Renews Renews
	// ExpiresAt is the stored token's expiry (zero when unknown).
	ExpiresAt time.Time
	// RenewableUntil is the last moment a browser-connected sign-in renews
	// (zero when unknown or not applicable).
	RenewableUntil time.Time
	// Ended is why an expired sign-in ended (EndedNone when it did not end
	// by a refusal, for example a --dev-token that simply ran out).
	Ended Ended
	// Rule names the Derive row that decided the view (for tests and logs).
	Rule string
}

// SignedIn reports whether the view is a usable sign-in.
func (v View) SignedIn() bool { return v.State == StateSignedIn }

// viewRule is one row of the Derive table.
type viewRule struct {
	name  string
	when  func(f Facts, k Kind) bool
	state State
	// renews decides the Renews answer for a matching row.
	renews func(f Facts, k Kind) Renews
}

// effectiveKind is the record's kind, else WorkOS when WorkOS material is
// stored, else unknown.
func effectiveKind(f Facts) Kind {
	if f.RecordPresent && f.Record.Kind != KindUnknown {
		return f.Record.Kind
	}
	if f.WorkOSRefreshPresent {
		return KindWorkOS
	}
	return KindUnknown
}

// browserRenewable reports whether a browser-connected record says the cloud
// renews it.
func browserRenewable(f Facts, k Kind) bool {
	return k == KindBrowserConnect && f.RecordPresent && f.Record.Renewable
}

// pastIdle reports whether a renewable record's token expired longer ago
// than the idle limit.
func pastIdle(f Facts) bool {
	until := f.Record.RenewableUntil()
	return !until.IsZero() && !f.Now.Before(until)
}

// pastExpiry reports whether the recorded token has expired.
func pastExpiry(f Facts) bool {
	return f.RecordPresent && !f.Record.ExpiresAt.IsZero() && !f.Now.Before(f.Record.ExpiresAt)
}

func renewsYes(Facts, Kind) Renews { return RenewsYes }
func renewsNo(Facts, Kind) Renews  { return RenewsNo }

// viewRules decide the state, top down. One test case per row.
var viewRules = []viewRule{
	{
		name:   "nothing stored",
		when:   func(f Facts, _ Kind) bool { return !f.APITokenPresent && !f.WorkOSRefreshPresent },
		state:  StateSignedOut,
		renews: renewsNo,
	},
	{
		name:   "renewal refused",
		when:   func(f Facts, _ Kind) bool { return f.RecordPresent && f.Record.Ended != EndedNone },
		state:  StateExpired,
		renews: renewsNo,
	},
	{
		name: "WorkOS refresh stored",
		// A browser-connected record wins over left-over WorkOS material:
		// that sign-in renews through the device key, never the old login.
		when:   func(f Facts, k Kind) bool { return f.WorkOSRefreshPresent && k != KindBrowserConnect },
		state:  StateSignedIn,
		renews: renewsYes,
	},
	{
		name:   "browser-connected, idle limit passed",
		when:   func(f Facts, k Kind) bool { return browserRenewable(f, k) && pastIdle(f) },
		state:  StateExpired,
		renews: renewsNo,
	},
	{
		name:   "browser-connected, renews",
		when:   browserRenewable,
		state:  StateSignedIn,
		renews: renewsYes,
	},
	{
		name: "expired, nothing renews it",
		// A browser-connected record without renewal terms (signed in
		// against a cloud released before renewal) is not "never renews": the
		// cloud may offer it by now, so the next cloud call tries (renews
		// unknown, below) and records the answer.
		when:   func(f Facts, k Kind) bool { return k != KindUnknown && k != KindBrowserConnect && pastExpiry(f) },
		state:  StateExpired,
		renews: renewsNo,
	},
	{
		name:  "token stored",
		when:  func(Facts, Kind) bool { return true },
		state: StateSignedIn,
		renews: func(_ Facts, k Kind) Renews {
			if k == KindUnknown || k == KindBrowserConnect {
				return RenewsUnknown
			}
			return RenewsNo
		},
	},
}

// Derive builds the view from local facts. It makes no network call: a
// sign-in whose token the cloud would now refuse can still read signed_in
// until the next request finds out and records why.
func Derive(f Facts) View {
	k := effectiveKind(f)
	v := View{Kind: k}
	if f.RecordPresent {
		v.ExpiresAt = f.Record.ExpiresAt
		if browserRenewable(f, k) {
			v.RenewableUntil = f.Record.RenewableUntil()
		}
	}
	for _, r := range viewRules {
		if r.when(f, k) {
			v.State, v.Renews, v.Rule = r.state, r.renews(f, k), r.name
			break
		}
	}
	if v.State == StateExpired && f.RecordPresent {
		v.Ended = f.Record.Ended
		if v.Ended == EndedNone && browserRenewable(f, k) {
			v.Ended = EndedIdle
		}
	}
	if v.State == StateSignedOut {
		v.Kind, v.ExpiresAt, v.RenewableUntil = KindUnknown, time.Time{}, time.Time{}
	}
	return v
}

// kindText is each kind in plain words.
var kindText = map[Kind]string{ //nolint:gosec // G101 false positive: display labels for sign-in kinds, not credentials
	KindWorkOS:         "WorkOS (observer cloud login)",
	KindBrowserConnect: "browser-connected (observer connect)",
	KindDevToken:       "--dev-token (local testing)",
	KindUnknown:        "unknown (signed in with an older Observer)",
}

// Text is the kind in plain words.
func (k Kind) Text() string {
	if t, ok := kindText[k]; ok {
		return t
	}
	return string(k)
}

// recoveryText is how to sign in again, per kind.
var recoveryText = map[Kind]string{ //nolint:gosec // G101 false positive: recovery instructions, not credentials
	KindWorkOS:         "run `observer cloud login`",
	KindDevToken:       "run `observer cloud login`",
	KindBrowserConnect: "sign in again with `observer connect` (or Settings > Account in the dashboard)",
	KindUnknown:        "sign in again with `observer connect` (or Settings > Account in the dashboard)",
}

// Recovery is how to sign in again after a sign-in of kind k ended.
func Recovery(k Kind) string {
	if t, ok := recoveryText[k]; ok {
		return t
	}
	return recoveryText[KindUnknown]
}
