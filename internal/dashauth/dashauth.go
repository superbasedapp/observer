package dashauth

import (
	"crypto/subtle"
	"fmt"
	"strconv"
)

// HeaderName is the request header a non-browser client carries the
// dashboard client token in.
const HeaderName = "X-Observer-Dashboard-Token" //nolint:gosec // G101: a header name, not a credential

// TokenLen is the length of a client token: 32 random bytes, hex encoded
// (the shape cmd/observer's token file writer makes).
const TokenLen = 64

// ValidToken reports whether s has the client token's shape: TokenLen
// lowercase hex characters.
func ValidToken(s string) bool {
	if len(s) != TokenLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Equal compares two tokens in constant time. An empty token never matches.
func Equal(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Account names one OS account: a POSIX uid, or a Windows SID.
type Account struct {
	// UID is the POSIX uid, -1 when the account is a SID.
	UID int
	// SID is the Windows security identifier ("S-1-5-21-..."), "" on POSIX.
	SID string
}

// UIDAccount is the account of a POSIX uid.
func UIDAccount(uid int) Account { return Account{UID: uid} }

// SIDAccount is the account of a Windows SID.
func SIDAccount(sid string) Account { return Account{UID: -1, SID: sid} }

// String names the account for a log or refusal line.
func (a Account) String() string {
	if a.SID != "" {
		return a.SID
	}
	if a.UID >= 0 {
		return "uid " + strconv.Itoa(a.UID)
	}
	return "an unknown account"
}

// systemSID is Windows' LocalSystem account (S-1-5-18).
const systemSID = "S-1-5-18"

// Owner classifies the account behind a connection against the daemon's.
type Owner int

// The closed Owner vocabulary. The zero value is OwnerUnknown.
const (
	// OwnerUnknown: the owner could not be read (Peer.Cause says why).
	OwnerUnknown Owner = iota
	// OwnerSame: the daemon's own account.
	OwnerSame
	// OwnerOther: another, unprivileged account.
	OwnerOther
	// OwnerPrivileged: root (uid 0) or Windows' LocalSystem. Such a process
	// already controls the owner's account (it can read the owner's files
	// and token, or attach to the daemon), so refusing it protects nothing.
	// It is also how WSL2's localhost forwarding delivers a Windows-side
	// caller (the VM's /init relay is root's).
	OwnerPrivileged
)

// Classify compares the peer's account with the daemon's (self).
func Classify(peer, self Account) Owner {
	switch {
	case peer.SID != "" && self.SID != "":
		if peer.SID == self.SID {
			return OwnerSame
		}
		if peer.SID == systemSID {
			return OwnerPrivileged
		}
		return OwnerOther
	case peer.SID == "" && self.SID == "" && peer.UID >= 0 && self.UID >= 0:
		if peer.UID == self.UID {
			return OwnerSame
		}
		if peer.UID == 0 {
			return OwnerPrivileged
		}
		return OwnerOther
	}
	return OwnerUnknown
}

// Cause says why an owner is unknown.
type Cause string

// The closed Cause vocabulary.
const (
	// CauseUnsupported: this platform offers no lookup.
	CauseUnsupported Cause = "unsupported"
	// CauseForeign: the listener's end of the connection is in this
	// kernel's table and the client end is not, so it lives in another
	// network stack (or was reset a moment ago).
	CauseForeign Cause = "foreign_stack"
	// CauseOwnerless: the client end is listed but owned by no account (its
	// process closed it after sending).
	CauseOwnerless Cause = "ownerless"
	// CauseGone: the connection is no longer listed.
	CauseGone Cause = "gone"
	// CauseUnreadable: the table or the peer process could not be read, the
	// read failed its self-check, or the client address is unknown.
	CauseUnreadable Cause = "unreadable"
)

// Peer is what the lookup found about the account behind a connection.
type Peer struct {
	Owner Owner
	// Account is the peer's account when it was read.
	Account Account
	// Cause says why the owner is unknown (OwnerUnknown only).
	Cause Cause
	// Detail is the lookup's own words, for the log and the refusal line.
	Detail string
}

// Platform is where the daemon runs, as the unknown-owner table reads it.
type Platform struct {
	// GOOS is runtime.GOOS.
	GOOS string
	// WSL: a Linux daemon inside WSL2.
	WSL bool
}

// unknownRow is one row of the unknown-owner table: what a write from a
// peer whose owner could not be read gets on a platform.
type unknownRow struct {
	name  string
	match func(p Platform, c Cause) bool
	admit bool
	why   string
}

// unknownRows are walked top-down; the first matching row decides
// (TestUnknownRuleRows, one case per row). Admit keeps the behaviour
// before PSA-1 for that case; refuse fails closed.
var unknownRows = []unknownRow{
	{
		"U1-wsl-foreign-stack", func(p Platform, c Cause) bool { return p.GOOS == "linux" && p.WSL && c == CauseForeign }, true,
		"under WSL2 mirrored networking a Windows-side caller's end of the connection is in Windows' network stack, which nothing inside the VM can read",
	},
	{
		"U2-linux-fail-closed", func(p Platform, _ Cause) bool { return p.GOOS == "linux" }, false,
		"on one Linux kernel both ends of a loopback connection are in its TCP table, so an end that is missing or owned by no account means the caller closed or reset it after sending, which is how a request would slip past this check",
	},
	{
		"U3-darwin-admit", func(p Platform, _ Cause) bool { return p.GOOS == "darwin" }, true,
		"the macOS lookup reads a kernel record Apple does not document; when it fails or fails its self-check the daemon cannot tell who called, and refusing would stop every same-user browser and CLI",
	},
	{
		"U4-windows-fail-closed", func(p Platform, _ Cause) bool { return p.GOOS == "windows" }, false,
		"a process the daemon's account cannot open or query is another account's (or an elevated one); the owner's own processes always resolve",
	},
	{
		"U5-no-lookup-admit", func(Platform, Cause) bool { return true }, true,
		"this platform offers no lookup, and refusing would stop every client",
	},
}

// UnknownRule returns whether a write from a peer whose owner could not be
// read is admitted on p, the deciding row and its reason.
func UnknownRule(p Platform, c Cause) (admit bool, row, why string) {
	for _, r := range unknownRows {
		if r.match(p, c) {
			return r.admit, r.name, r.why
		}
	}
	return true, "", ""
}

// Facts are what the request path knows about one request.
type Facts struct {
	// Mutating: an unsafe method, a WebSocket upgrade, or a path under /ws/
	// (the dashboard's callerMutates).
	Mutating bool
	// LocalPeer: the TCP peer is on this machine (callerid.IsLocalPeer). A
	// remote peer is judged by the remote handler's own authorization.
	LocalPeer bool
	// Peer is the lookup's answer.
	Peer Peer
	// Platform is where the daemon runs.
	Platform Platform
	// TokenRequired: [dashboard].require_client_token is on. When the daemon
	// could not load a valid token, no presented token is valid, so every
	// non-browser write is refused (fail closed).
	TokenRequired bool
	// TokenPresented: the request carries HeaderName.
	TokenPresented bool
	// TokenValid: the presented token is the daemon's (Equal).
	TokenValid bool
	// Browser: the request carries an Origin or Referer header, which a
	// browser always sends on a write and the dashboard's browser guard
	// then checks is the dashboard's own origin.
	Browser bool
}

// Verdict is the outcome of one request's check.
type Verdict int

// The closed Verdict vocabulary.
const (
	// Allow lets the request through.
	Allow Verdict = iota
	// RefuseOtherAccount refuses a write from another account's socket.
	RefuseOtherAccount
	// RefuseUnidentified refuses a write whose owner could not be read on
	// a platform whose unknown-owner row fails closed.
	RefuseUnidentified
	// RefuseTokenMissing refuses a non-browser write without the client
	// token while it is required.
	RefuseTokenMissing
	// RefuseTokenInvalid refuses a write whose client token is not the
	// daemon's while it is required.
	RefuseTokenInvalid
)

// The refusal statuses (plain integers: the package does not import
// net/http).
const (
	StatusUnauthorized = 401
	StatusForbidden    = 403
)

// The JSON error codes of the refusals.
const (
	CodeOtherAccount = "peer_other_account"
	CodeUnidentified = "peer_unidentified"
	CodeTokenMissing = "dashboard_token_required"
	CodeTokenInvalid = "dashboard_token_invalid"
)

// Decision is one request's verdict.
type Decision struct {
	Verdict Verdict
	// Rule is the deciding row.
	Rule string
	// Status and Code are the refusal's HTTP status and JSON error code
	// (zero for Allow).
	Status int
	Code   string
	// Reason is the refusal line (empty for Allow).
	Reason string
}

// decideRow is one row of the per-request table.
type decideRow struct {
	name   string
	decide func(f Facts) (Verdict, bool)
}

// decideRows are walked top-down; the first deciding row wins (TestDecide,
// one case per row).
var decideRows = []decideRow{
	{"D1-read-only", func(f Facts) (Verdict, bool) { return Allow, !f.Mutating }},
	{"D2-remote-peer", func(f Facts) (Verdict, bool) { return Allow, !f.LocalPeer }},
	// Another account's socket is refused before any token is read: the
	// token is the owner's, and the owner rule holds whatever it says.
	{"D3-other-account", func(f Facts) (Verdict, bool) {
		return RefuseOtherAccount, f.Peer.Owner == OwnerOther
	}},
	// A presented token is always verified while one is required: a wrong
	// one is refused, never ignored (internal/proxyauth's rule).
	{"D4-token-invalid", func(f Facts) (Verdict, bool) {
		return RefuseTokenInvalid, f.TokenRequired && f.TokenPresented && !f.TokenValid
	}},
	// The right token proves the caller could read the owner-only token
	// file: the owner (or a privileged account), including where the
	// owner could not be read.
	{"D5-token-valid", func(f Facts) (Verdict, bool) { return Allow, f.TokenRequired && f.TokenValid }},
	{"D6-token-missing", func(f Facts) (Verdict, bool) { return RefuseTokenMissing, f.TokenRequired && !f.Browser }},
	{"D7-same-account", func(f Facts) (Verdict, bool) { return Allow, f.Peer.Owner == OwnerSame }},
	{"D8-privileged-account", func(f Facts) (Verdict, bool) { return Allow, f.Peer.Owner == OwnerPrivileged }},
	{"D9-unknown-owner", func(f Facts) (Verdict, bool) {
		if admit, _, _ := UnknownRule(f.Platform, f.Peer.Cause); admit {
			return Allow, true
		}
		return RefuseUnidentified, true
	}},
}

// Decide walks the per-request table.
func Decide(f Facts) Decision {
	for _, r := range decideRows {
		if v, ok := r.decide(f); ok {
			return decision(v, r.name, f)
		}
	}
	return decision(RefuseUnidentified, "", f)
}

// decision fills the status, code and reason of verdict v.
func decision(v Verdict, rule string, f Facts) Decision {
	d := Decision{Verdict: v, Rule: rule}
	switch v {
	case RefuseOtherAccount:
		d.Status, d.Code = StatusForbidden, CodeOtherAccount
		d.Reason = fmt.Sprintf("refused: this request comes from a process of another account on this machine (%s), and only the account this Observer daemon runs as may change its settings, launch a terminal or approve anything through its dashboard (security ledger PSA-1, rule %s)", f.Peer.Account, rule)
	case RefuseUnidentified:
		_, row, why := UnknownRule(f.Platform, f.Peer.Cause)
		detail := f.Peer.Detail
		if detail == "" {
			detail = string(f.Peer.Cause)
		}
		d.Status, d.Code = StatusForbidden, CodeUnidentified
		d.Reason = fmt.Sprintf("refused: the account behind this request could not be identified (%s), and on this platform such a write is refused: %s (security ledger PSA-1, rules %s and %s)", detail, why, rule, row)
	case RefuseTokenMissing:
		d.Status, d.Code = StatusUnauthorized, CodeTokenMissing
		d.Reason = "this Observer dashboard requires its client token for a write from a non-browser client ([dashboard].require_client_token): send the token in the file [dashboard].client_token_file names in the " + HeaderName + " header; the observer CLI and the VS Code extension send it when they can read that file (security ledger PSA-1, rule " + rule + ")"
	case RefuseTokenInvalid:
		d.Status, d.Code = StatusUnauthorized, CodeTokenInvalid
		d.Reason = "the dashboard client token in the " + HeaderName + " header is not valid for this Observer daemon (security ledger PSA-1, rule " + rule + ")"
	}
	return d
}
