package dashapi

import (
	"context"
	"errors"
)

// securitycloud.go is the dashboard seam of the Infrastructure security
// page's Cloud card (component security.cloud, security gap closure plan
// lane C2). Plain types only: the dashboard never runs Prowler; cmd/observer
// injects the funcs (security_cloud_dashboard.go).

// The refusals a SecurityCloud func returns, wrapped; the dashboard maps
// each to its status with errors.Is.
var (
	// ErrCloudNotSelected: security.cloud is not selected on this node.
	ErrCloudNotSelected = errors.New("the security.cloud component is not selected")
	// ErrCloudBadRequest: the account, profile, endpoint, service or file
	// was refused.
	ErrCloudBadRequest = errors.New("the cloud request was refused")
	// ErrCloudNotRegistered: the account is not registered.
	ErrCloudNotRegistered = errors.New("the cloud account is not registered")
	// ErrCloudForeign: the results were about another account or cloud.
	ErrCloudForeign = errors.New("the results were about another account")
	// ErrCloudBusy: another cloud scan is running.
	ErrCloudBusy = errors.New("another cloud scan is running")
)

// CloudAcceptNeeded is the answer to a registration without the accept: the
// sentence the person accepts, which names the account.
type CloudAcceptNeeded struct {
	AcceptText string
}

func (e *CloudAcceptNeeded) Error() string { return "accept_required" }

// CloudProvider is one cloud the card offers.
type CloudProvider struct {
	// CLIFound: the provider's command line is on PATH (looked up, never
	// run).
	CLIFound     bool   `json:"cli_found"`
	ID           string `json:"id"`
	Name         string `json:"name"`
	AccountWord  string `json:"account_word"`
	Login        string `json:"login"`
	Roles        string `json:"roles"`
	NeedsProfile bool   `json:"needs_profile"`
	// ProfileOptional: a profile may be named (the active one otherwise);
	// ProfileWord names what it is.
	ProfileOptional bool   `json:"profile_optional,omitempty"`
	ProfileWord     string `json:"profile_word,omitempty"`
	// Engine is what reads the cloud: "prowler", or "observer" for
	// Observer's own read-only checks (no Prowler needed, no import).
	Engine string `json:"engine"`
	// StandIn: a local stand-in endpoint may be named.
	StandIn bool `json:"stand_in,omitempty"`
}

// CloudAccount is one registered account.
type CloudAccount struct {
	SubjectID  string `json:"subject_id"`
	RootHash   string `json:"root_hash"`
	Provider   string `json:"provider"`
	Account    string `json:"account"`
	Profile    string `json:"profile,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	Label      string `json:"label"`
	AcceptedAt string `json:"accepted_at,omitempty"`
	LastRunAt  string `json:"last_run_at,omitempty"`
}

// CloudState is the Cloud card's state.
type CloudState struct {
	Compiled bool `json:"compiled"`
	Selected bool `json:"selected"`
	// ProwlerFound: a prowler is on PATH; ProwlerVersion is what it said,
	// ProwlerTested whether that version's results were checked.
	ProwlerFound   bool   `json:"prowler_found"`
	ProwlerVersion string `json:"prowler_version,omitempty"`
	ProwlerTested  bool   `json:"prowler_tested"`
	TestedVersion  string `json:"tested_version"`
	// Beta is the sentence that marks the check as beta (seccloud.BetaNote).
	Beta      string          `json:"beta,omitempty"`
	Providers []CloudProvider `json:"providers"`
	Accounts  []CloudAccount  `json:"accounts"`
	// ProwlerManaged: the Prowler found is Observer's own install.
	ProwlerManaged bool `json:"prowler_managed,omitempty"`
	// Fixes are the card's reasons with their fixes: the component, the
	// Prowler, and per provider its command line and sign-in.
	Fixes []Fix `json:"fixes"`
}

// CloudRegisterRequest registers one account. Accept must repeat the
// account id: the person accepted the sentence that names it.
type CloudRegisterRequest struct {
	Provider string `json:"provider"`
	Account  string `json:"account"`
	Profile  string `json:"profile,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Label    string `json:"label,omitempty"`
	Accept   string `json:"accept,omitempty"`
}

// CloudScanRequest scans one registered account; Services limits it to
// some of Prowler's services.
type CloudScanRequest struct {
	SubjectID string   `json:"subject_id"`
	Services  []string `json:"services,omitempty"`
}

// CloudImportRequest imports a Prowler OCSF results file on this machine
// for one registered account.
type CloudImportRequest struct {
	SubjectID string `json:"subject_id"`
	Path      string `json:"path"`
}

// CloudRemoveRequest withdraws an account's registration.
type CloudRemoveRequest struct {
	SubjectID string `json:"subject_id"`
}

// CloudScanResult is a finished scan or import, in Observer's own words.
type CloudScanResult struct {
	SubjectID  string `json:"subject_id"`
	RootHash   string `json:"root_hash"`
	Label      string `json:"label"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason,omitempty"`
	ReasonText string `json:"reason_text,omitempty"`
	Passed     int    `json:"passed"`
	Failed     int    `json:"failed"`
	Muted      int    `json:"muted"`
	Checks     int    `json:"checks"`
	// Errors is how many errors Prowler logged; after one, older findings
	// on resources the run did not return stay open.
	Errors     int      `json:"errors"`
	NotChecked []string `json:"not_checked"`
	New        int      `json:"new"`
	Closed     int      `json:"closed"`
	Notes      []string `json:"notes,omitempty"`
	// ProwlerError is the end of Prowler's own error output when it failed;
	// shown to the person, never recorded.
	ProwlerError string `json:"prowler_error,omitempty"`
	// Fix is the reason's fix when the scan did not fully check.
	Fix *Fix `json:"fix,omitempty"`
}

// SecurityCloud is the Cloud card's seam. Nil answers 404 on
// /api/security/cloud*.
type SecurityCloud struct {
	State    func(ctx context.Context) (CloudState, error)
	Register func(ctx context.Context, req CloudRegisterRequest) (CloudAccount, error)
	Remove   func(ctx context.Context, req CloudRemoveRequest) error
	Scan     func(ctx context.Context, req CloudScanRequest) (CloudScanResult, error)
	Import   func(ctx context.Context, req CloudImportRequest) (CloudScanResult, error)
	// Prowler is Observer's own Prowler install; InstallProwler starts it
	// (without the accept it answers CloudAcceptNeeded with the sentence).
	Prowler        func(ctx context.Context) ProwlerInstallState
	InstallProwler func(ctx context.Context, req ProwlerInstallRequest) (ProwlerInstallState, error)
}
