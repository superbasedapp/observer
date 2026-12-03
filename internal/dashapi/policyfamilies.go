package dashapi

import (
	"context"
	"errors"
)

// ErrPolicyFamilyRequest marks a PolicyFamiliesService.Decide refusal the
// caller caused (an unknown family or action, --published on a node with no
// enrolment): the dashboard answers 400 with its message.
var ErrPolicyFamilyRequest = errors.New("policy family request")

// PolicyFamiliesService is the dashboard's seam onto this machine's
// [org_client.policy] accept lists (Settings > Organization "Policy
// families"; the CLI twin is `observer org policy`). cmd wires it over the
// same functions the CLI runs, so the two surfaces write through the one
// config writer (config.PatchFile) and record the same decisions. Nil = not
// wired (the routes answer 501).
type PolicyFamiliesService interface {
	// Status reports the families this build can accept, which of them the
	// organization publishes, and how each stands on this machine.
	Status(ctx context.Context) (PolicyFamiliesStatus, error)
	// Decide applies one accept / decline and returns the new status.
	Decide(ctx context.Context, req PolicyFamilyRequest) (PolicyFamilyResult, error)
}

// PolicyFamiliesStatus is GET /api/enrolment/policy-families and the data
// behind `observer org policy list`. Every string field is a closed
// vocabulary or a value this machine owns (a family name, its own config
// path, its own error text) EXCEPT OrgName, which is the organization's own
// free-text name: surfaces render it as text, never as markup, and never
// interpolate it into a command.
type PolicyFamiliesStatus struct {
	// Class is policyaccept.NodeClass: unenrolled, individual,
	// managed_no_consent, team or owner.
	Class string `json:"class"`
	// OrgName is the enrolled organization's name ("" when not enrolled).
	// It is free text the organization chose (the enrolment's org_name).
	OrgName string `json:"org_name,omitempty"`
	// TeamChoice is policyaccept.TeamChoice for a team or owner node: ""
	// (not answered), accept_published or declined.
	TeamChoice string `json:"team_choice,omitempty"`
	// OwnerDisclosure is true for an owner node that has not been told yet
	// that it accepts its organization's policy automatically (it enrolled
	// through a surface that did not say so, or was raised to the owner
	// class after an upgrade): the one-time disclosure is shown, and
	// nothing is accepted until the owner answers it.
	OwnerDisclosure bool `json:"owner_disclosure,omitempty"`
	// RecordError is set when this machine's decision record cannot be
	// read: nothing is accepted automatically and nothing is written until
	// RepairCommand sets it aside.
	RecordError   string `json:"record_error,omitempty"`
	RepairCommand string `json:"repair_command,omitempty"`
	// AutoAccepted lists the families accepted automatically for this
	// enrolment (owner_auto, team_once) that the lists still carry: what
	// `decline --published --remove-accepted` would remove.
	AutoAccepted []string `json:"auto_accepted,omitempty"`
	// ConfigPath is the config.toml the lists live in.
	ConfigPath string `json:"config_path"`
	// PublishedKnown is false until the daemon has recorded what the
	// organization publishes (a node that has not polled since this build).
	PublishedKnown bool `json:"published_known"`
	// Families is one row per family this build can accept, sorted.
	Families []PolicyFamilyRow `json:"families"`
}

// PolicyFamilyRow is one family on this machine.
type PolicyFamilyRow struct {
	Family string `json:"family"`
	// Published is true when the organization delivers a verified body for
	// it; PublishedVersion is that body's version (0 when unknown).
	Published        bool  `json:"published"`
	PublishedVersion int64 `json:"published_version,omitempty"`
	// State is policyaccept.State: accepted_enforce, accepted, declined or
	// not_accepted.
	State string `json:"state"`
	// DecidedBy names who last decided it on this machine for this
	// enrolment: owner_auto, team_once, operator, enrolment, or "".
	DecidedBy string `json:"decided_by,omitempty"`
	// Pending is policyaccept.Action for the family right now: none,
	// accept_enforce (the daemon accepts it at the next delivery) or ask.
	Pending string `json:"pending"`
	// AcceptKey / PreauthKey are the [org_client.policy] keys this family is
	// written under (the _module_ twins for a family released binaries do
	// not know).
	AcceptKey  string `json:"accept_key"`
	PreauthKey string `json:"preauth_key"`
	// GrantGoverns is true when the verified grant's authority governs the
	// family: only then does an automatic accept pre-authorize enforcement.
	GrantGoverns bool `json:"grant_governs,omitempty"`
}

// PolicyFamilyRequest is POST /api/org/policy-families/decide.
type PolicyFamilyRequest struct {
	// Action is "accept" or "decline".
	Action string `json:"action"`
	// Family names one family. Empty with Published set answers a team
	// organization's one-time question instead.
	Family string `json:"family,omitempty"`
	// Enforce, with accept, also pre-authorizes enforce mode.
	Enforce bool `json:"enforce,omitempty"`
	// Published: accept (with enforcement) or decline every family the
	// organization publishes, now and later (a team's one-time answer; an
	// owner's acknowledgement or opt-out).
	Published bool `json:"published,omitempty"`
	// RemoveAutoAccepted, with decline + Published, also removes the
	// families accepted automatically for this enrolment (owner_auto,
	// team_once) from the lists.
	RemoveAutoAccepted bool `json:"remove_auto_accepted,omitempty"`
}

// PolicyFamilyResult is the decide response: the new status, whether
// config.toml changed, and whether the running daemon applies the change
// without a restart.
type PolicyFamilyResult struct {
	Status  PolicyFamiliesStatus `json:"status"`
	Changed bool                 `json:"changed"`
	// Families lists the families the request changed.
	Families []string `json:"families,omitempty"`
	// AppliesLive is true when a running daemon re-reads the lists without
	// a restart (it does since demo finding #23; false only when no daemon
	// runs on this machine's database, so it applies at the next start).
	AppliesLive bool `json:"applies_live"`
	// Released lists families removed because the enrolment that accepted
	// them automatically has ended (noticed while handling this request).
	Released []string `json:"released,omitempty"`
}
