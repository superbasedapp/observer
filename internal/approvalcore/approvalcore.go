package approvalcore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Status is the one six-value app_approval_request.status vocabulary (the
// same six values as pdp.ApprovalStatuses): never a stale or invalid
// sentinel.
type Status string

// Approval statuses.
const (
	StatusPending     Status = "pending"
	StatusApproved    Status = "approved"
	StatusDenied      Status = "denied"
	StatusExpired     Status = "expired"
	StatusConsumed    Status = "consumed"
	StatusInvalidated Status = "invalidated"
)

// Statuses is the closed vocabulary in DDL order (the migration's CHECK).
var Statuses = []Status{StatusPending, StatusApproved, StatusDenied, StatusExpired, StatusConsumed, StatusInvalidated}

// Open reports whether s is a status a redemption may still act on
// (pending or approved): the statuses the per-digest partial unique index
// covers.
func (s Status) Open() bool { return s == StatusPending || s == StatusApproved }

// Known reports whether s is one of Statuses.
func (s Status) Known() bool {
	for _, k := range Statuses {
		if s == k {
			return true
		}
	}
	return false
}

// Source is how an approval was parked.
type Source string

// Sources.
const (
	// SourceAdmit: an ask verdict on POST /v1/sdk/admit with defer set. The
	// binding carries the published admission.input policy hash, so a policy
	// change invalidates an approved, unconsumed row.
	SourceAdmit Source = "admit"
	// SourceDirect: POST /v1/sdk/approvals, an app parking a tool call with
	// no admission verdict. The binding carries no policy hash.
	SourceDirect Source = "direct"
	// SourceAdmitChanged: a call that differed from an approved admit row,
	// parked as a new approval when it was redeemed. It never went through
	// admission, so it carries no criterion or severity; its binding carries
	// the policy hash in force when it was parked, as an admit row's does.
	SourceAdmitChanged Source = "admit_changed"
	// SourceDirectChanged: a call that differed from an approved direct row,
	// parked as a new approval when it was redeemed. No policy hash.
	SourceDirectChanged Source = "direct_changed"
)

// sourceRules is the per-source capability table: whether the binding is
// bound to the org's published admission policy, and the source a call that
// changed against an approved row of this source parks under.
var sourceRules = map[Source]struct {
	policyBound bool
	changed     Source
}{
	SourceAdmit:         {policyBound: true, changed: SourceAdmitChanged},
	SourceDirect:        {policyBound: false, changed: SourceDirectChanged},
	SourceAdmitChanged:  {policyBound: true, changed: SourceAdmitChanged},
	SourceDirectChanged: {policyBound: false, changed: SourceDirectChanged},
}

// Known reports whether s is a source the table names.
func (s Source) Known() bool { _, ok := sourceRules[s]; return ok }

// PolicyBound reports whether a row of source s binds the policy hash (an
// unknown source binds nothing).
func (s Source) PolicyBound() bool { return sourceRules[s].policyBound }

// Changed is the source a call that changed against an approved row of
// source s parks under: it keeps s's policy binding and says the call was
// never decided as asked (W3-FIX-A item 2). An unknown source has none ("").
func (s Source) Changed() Source { return sourceRules[s].changed }

// Defaults.
const (
	// DefaultTTL is how long a parked approval may wait (pdp's
	// DefaultApprovalTTL).
	DefaultTTL = 24 * time.Hour
	// MinTTL and MaxTTL bound an org's ttl_seconds setting (the migration's
	// CHECK: 60 to 604800).
	MinTTL = time.Minute
	MaxTTL = 7 * 24 * time.Hour
	// PollHint is the retry_after_ms an SDK waits between polls.
	PollHint = 5 * time.Second
	// MaxNoteRunes bounds a reviewer's note.
	MaxNoteRunes = 280
	// MaxReviewers bounds an org's reviewer list.
	MaxReviewers = 50
)

// Answer codes (contract C3-6): the only two this feature adds.
const (
	// CodeApprovalRequired is the 202 answer of a parked (or still pending)
	// approval on /v1/sdk.
	CodeApprovalRequired = "approval_required"
	// CodeApprovalAlreadyUsed is the 409 answer of a consumed approval
	// presented again.
	CodeApprovalAlreadyUsed = "approval_already_used"
)

// Binding is the call an approval decision is bound to (contract C3-9).
type Binding struct {
	Tool string
	// Args is the call's raw JSON arguments: an object, or empty (null).
	Args       json.RawMessage
	Service    string
	RunID      string
	PolicyHash string
}

// ErrBinding marks a binding whose digest cannot be computed (a duplicate
// member, a non-object args value, invalid JSON): the call parks nothing.
var ErrBinding = errors.New("approvalcore: the call's binding cannot be computed")

// CanonicalArgs canonicalises a call's args: empty is null, otherwise it
// must be a JSON object with no duplicate member at any depth.
func CanonicalArgs(args json.RawMessage) ([]byte, error) {
	t := bytes.TrimSpace(args)
	if len(t) == 0 || string(t) == "null" {
		return []byte("null"), nil
	}
	if t[0] != '{' {
		return nil, fmt.Errorf("%w: args must be a JSON object", ErrBinding)
	}
	canon, err := CanonicalJSON(t)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBinding, err)
	}
	return canon, nil
}

// Digest is the decision binding of contract C3-9: the hex SHA-256 over the
// RFC 8785 canonical JSON of {"args", "policy_hash", "run_id", "service",
// "tool"}. Args are canonicalised first (empty is null); a duplicate member
// anywhere refuses (ErrBinding), as pdp.RequestDigest does.
func Digest(b Binding) (string, error) {
	args, err := CanonicalArgs(b.Args)
	if err != nil {
		return "", err
	}
	obj, err := json.Marshal(struct {
		Args       json.RawMessage `json:"args"`
		PolicyHash string          `json:"policy_hash"`
		RunID      string          `json:"run_id"`
		Service    string          `json:"service"`
		Tool       string          `json:"tool"`
	}{args, b.PolicyHash, b.RunID, b.Service, b.Tool})
	if err != nil {
		return "", fmt.Errorf("approvalcore.Digest: %w", err)
	}
	canon, err := CanonicalJSON(obj)
	if err != nil {
		return "", fmt.Errorf("approvalcore.Digest: %w", err)
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// MessageSHA256 is the hex SHA-256 of the trimmed message text: the same
// value as appadmit.HashMessage (and the node's message hash), pinned equal
// by a test.
func MessageSHA256(text string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(text)))
	return hex.EncodeToString(sum[:])
}

// MessageArgs is the args of a message-only binding (an admit with no tool):
// {"message_sha256": <hex>}, so a decision covers exactly that message and
// the text itself is never stored.
func MessageArgs(text string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{"message_sha256": MessageSHA256(text)})
	return b
}

// Record is one app_approval_request row. It carries the digest and
// metadata only: no arguments, no message text and no preview.
type Record struct {
	OrgID         string
	ID            string
	RequestDigest string
	Source        Source
	Tool          string
	Service       string
	RunID         string
	PolicyHash    string
	PolicyVersion string
	// Criterion and Severity are the ask verdict's (admit rows).
	Criterion string
	Severity  string
	// VerdictID is the admit verdict's id; TraceID the trace the app sent.
	VerdictID     string
	TraceID       string
	CredID        string
	WorkspaceID   string
	EnvironmentID string
	// Reviewers is the member-id list snapshotted onto the row at park
	// (empty = any holder of the decide permission).
	Reviewers    []string
	Status       Status
	ConsumeFence int64
	DecidedBy    string
	DecidedAt    time.Time
	Note         string
	ConsumedAt   time.Time
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

// Expired reports whether r is past its expiry at now.
func (r Record) Expired(now time.Time) bool {
	return !r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt)
}

// MayDecide reports whether member may decide r: anyone holding the route's
// permission when the row names no reviewer, else only a named reviewer.
func (r Record) MayDecide(member string) bool {
	if len(r.Reviewers) == 0 {
		return true
	}
	for _, m := range r.Reviewers {
		if m != "" && m == member {
			return true
		}
	}
	return false
}

// Settings is one org's app approvals settings (app_approval_settings; no
// row = the zero value with TTL DefaultTTL: off).
type Settings struct {
	Enabled     bool
	Reviewers   []string
	TTL         time.Duration
	NotifyEmail bool
	UpdatedAt   time.Time
	UpdatedBy   string
}

// EffectiveTTL is s.TTL, or DefaultTTL when unset.
func (s Settings) EffectiveTTL() time.Duration {
	if s.TTL <= 0 {
		return DefaultTTL
	}
	return s.TTL
}

// HasReviewer reports whether member is on the org's reviewer list.
func (s Settings) HasReviewer(member string) bool {
	for _, m := range s.Reviewers {
		if m == member {
			return true
		}
	}
	return false
}

// settingsRules validate a settings write, walked top-down; the first
// failing rule names the refusal.
var settingsRules = []struct {
	name string
	bad  func(Settings) bool
}{
	{"ttl_seconds must be between 60 and 604800", func(s Settings) bool { return s.TTL != 0 && (s.TTL < MinTTL || s.TTL > MaxTTL) }},
	{"ttl_seconds must be whole seconds", func(s Settings) bool { return s.TTL%time.Second != 0 }},
	{"at most 50 reviewers", func(s Settings) bool { return len(s.Reviewers) > MaxReviewers }},
	{"a reviewer id is empty", func(s Settings) bool {
		for _, m := range s.Reviewers {
			if strings.TrimSpace(m) == "" {
				return true
			}
		}
		return false
	}},
	{"a reviewer is listed twice", func(s Settings) bool {
		seen := map[string]bool{}
		for _, m := range s.Reviewers {
			if seen[m] {
				return true
			}
			seen[m] = true
		}
		return false
	}},
}

// ValidateSettings refuses a settings write the table rejects.
func ValidateSettings(s Settings) error {
	for _, r := range settingsRules {
		if r.bad(s) {
			return fmt.Errorf("approvalcore: %s", r.name)
		}
	}
	return nil
}

// ValidNote reports whether note fits a reviewer's note (at most
// MaxNoteRunes runes, no control characters other than a newline).
func ValidNote(note string) bool {
	n := 0
	for _, r := range note {
		n++
		if r < 0x20 && r != '\n' {
			return false
		}
	}
	return n <= MaxNoteRunes
}
