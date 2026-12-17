package dashapi

import (
	"context"
	"errors"
)

// securitysecretcheck.go is the dashboard seam of a secret finding's "Check
// if this still works" button (component security.secret-check, security
// gap closure plan lane S9). Plain types only: the dashboard never reads the
// secret or reaches the issuer; cmd/observer injects the funcs
// (security_secret_check_dashboard.go).

// The refusals a SecuritySecretCheck func returns, wrapped; the dashboard
// maps each to its status with errors.Is.
var (
	// ErrSecretCheckNotSelected: security.secret-check is not selected.
	ErrSecretCheckNotSelected = errors.New("the security.secret-check component is not selected")
	// ErrSecretCheckOrgOff: a managed machine whose organization has not
	// allowed the check.
	ErrSecretCheckOrgOff = errors.New("the organization has not allowed the secret check")
	// ErrSecretCheckNotAccepted: the finding's issuer has no recorded
	// accept (each issuer has its own).
	ErrSecretCheckNotAccepted = errors.New("the secret check is not accepted yet for this key's issuer")
	// ErrSecretCheckBadIssuer: an accept that names no issuer row.
	ErrSecretCheckBadIssuer = errors.New("no such issuer")
	// ErrSecretCheckBadFinding: no such finding, not an open secret
	// finding, or its project is not known on this machine.
	ErrSecretCheckBadFinding = errors.New("the finding cannot be checked")
	// ErrSecretCheckBusy: another check started from the dashboard is
	// running.
	ErrSecretCheckBusy = errors.New("a secret check is already running")
)

// SecretCheckAcceptNeeded is the refusal of a check whose issuer has no
// recorded accept; it names the issuer (known only after the value is read
// for a generic assignment finding) so the drawer can show its accept. It
// matches ErrSecretCheckNotAccepted.
type SecretCheckAcceptNeeded struct{ Issuer string }

func (e SecretCheckAcceptNeeded) Error() string {
	return ErrSecretCheckNotAccepted.Error() + ": " + e.Issuer
}

// Is makes the refusal match ErrSecretCheckNotAccepted.
func (e SecretCheckAcceptNeeded) Is(target error) bool { return target == ErrSecretCheckNotAccepted }

// SecretCheckIssuer is one issuer row as the drawer names it, with its own
// accept: accepting one issuer never lets a check send a key to another.
type SecretCheckIssuer struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	RevokeURL string `json:"revoke_url"`
	// Rules are the finding rules whose keys this issuer checks.
	Rules      []string `json:"rules"`
	Accepted   bool     `json:"accepted"`
	AcceptedAt string   `json:"accepted_at,omitempty"`
	AcceptedOn string   `json:"accepted_on,omitempty"`
	AcceptText string   `json:"accept_text"`
}

// SecretCheckState is what the drawer needs before a check: whether the
// check may run here and each issuer with its accept.
type SecretCheckState struct {
	Selected bool `json:"selected"`
	// Blocked is the sentence that says why a selected check may not run
	// (a managed machine whose organization has not allowed it).
	Blocked string              `json:"blocked,omitempty"`
	Issuers []SecretCheckIssuer `json:"issuers"`
	// GenericRules are the generic assignment rules ("secret.secret_assignment",
	// ...): the drawer offers the check on them, and the value's own shape
	// decides the issuer when it is read (or none, "could not tell").
	GenericRules []string `json:"generic_rules"`
	// Fix is why the check cannot run here with its fix (turn it on, or
	// the organization's setting and a request); nil when it can.
	Fix *Fix `json:"fix,omitempty"`
}

// SecretCheckAcceptRequest names the issuer whose accept is recorded.
type SecretCheckAcceptRequest struct {
	Issuer string `json:"issuer"`
}

// SecretCheckRequest names the finding to check.
type SecretCheckRequest struct {
	FindingID string `json:"finding_id"`
}

// SecretCheckResult is one check's answer. It never holds the value.
type SecretCheckResult struct {
	FindingID  string `json:"finding_id"`
	Issuer     string `json:"issuer,omitempty"`
	IssuerName string `json:"issuer_name,omitempty"`
	Verdict    string `json:"verdict"`
	Reason     string `json:"reason"`
	Sent       bool   `json:"sent"`
	Words      string `json:"words"`
	RevokeURL  string `json:"revoke_url,omitempty"`
	File       string `json:"file,omitempty"`
	CheckedAt  string `json:"checked_at"`
}

// SecuritySecretCheck is the seam.
type SecuritySecretCheck struct {
	State  func(ctx context.Context) SecretCheckState
	Accept func(ctx context.Context, req SecretCheckAcceptRequest) error
	Run    func(ctx context.Context, req SecretCheckRequest) (SecretCheckResult, error)
}
