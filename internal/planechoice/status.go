package planechoice

// LatestTrace is the newest app trace this machine holds: identifiers and a
// time only, never content.
type LatestTrace struct {
	TraceID   string `json:"trace_id"`
	Name      string `json:"name,omitempty"`
	Service   string `json:"service,omitempty"`
	StartedAt string `json:"started_at,omitempty"`
}

// AppsStatus is the plain fact set the daemon reports about AI Apps on this
// machine. The daemon (cmd/observer) gathers it; the dashboard reads it
// through one seam and never imports the obs subsystem.
type AppsStatus struct {
	// InBuild: app observability is compiled into this binary.
	InBuild bool
	// Component is the obs component's state.
	Component ComponentState
	// On: AI Apps is serving in this process (routes and trace handler).
	On bool
	// ConfiguredOn: [observability] enabled in the saved config (it may be
	// on in the file while this process waits, or off in the file while
	// this process still serves until the next start).
	ConfiguredOn bool
	// HotEnable: this daemon can turn AI Apps on without a restart.
	HotEnable bool
	Receiver  Receiver
	// LatestTrace is nil when no trace has arrived (or AI Apps is off in
	// this process and nothing was read).
	LatestTrace *LatestTrace
	Consent     ConsentFacts
	// Pending: see EnableFacts.Pending.
	Pending []string
	// AppsOnly is app-only edge mode's state (apps seam 2.10).
	AppsOnly AppsOnlyStatus
	// ServedApps are the AI apps this machine served (apps seam 2.12).
	ServedApps []ServedApp
	// SignIn is the machine's organization sign-in (apps seam 2.8).
	SignIn SignInStatus
	// AdmissionCopy is the organization policy the local admission policy
	// was copied from at sign-out; nil when it is not such a copy.
	AdmissionCopy *AdmissionCopy
}

// SignInStatus is the machine's sign-in state as the dashboard shows it
// (apps seam 2.8, govern.SignInState): the Policies page words it.
type SignInStatus struct {
	SignedIn     bool   `json:"signed_in"`
	Managed      bool   `json:"managed"`
	OrgName      string `json:"org_name"`
	DashboardURL string `json:"dashboard_url"`
}

// AdmissionCopy records that the local admission policy is a copy of an
// organization's policy made at sign-out, and what it left out.
type AdmissionCopy struct {
	Org           string   `json:"org"`
	Version       int64    `json:"version"`
	JudgedRemoved []string `json:"judged_removed"`
	CopiedAt      string   `json:"copied_at"`
}

// ServedApp is one AI app this machine served and the admission route it
// reported on its spans (apps seam build contract 2.12; obs table
// obs_app_route_state). OrgPublishedVersion is the admission.input version
// the organization published to this machine (0 when signed out); Stale is
// PolicyVersion < OrgPublishedVersion.
type ServedApp struct {
	Service             string `json:"service"`
	Environment         string `json:"environment"`
	Route               string `json:"route"`
	RouteSource         string `json:"route_source"`
	PolicyVersion       int64  `json:"policy_version"`
	OrgPublishedVersion int64  `json:"org_published_version"`
	Stale               bool   `json:"stale"`
	SDKLang             string `json:"sdk_lang"`
	SDKVersion          string `json:"sdk_version"`
	LastSeenAt          string `json:"last_seen_at"`
}

// AppsOnlyStatus is app-only edge mode's state (apps seam 2.10): Set is
// [observer] apps_only in the saved config, Effective whether it is in
// force, Refused why a set value is not honoured on a managed machine.
type AppsOnlyStatus struct {
	Set       bool
	Effective bool
	Refused   string
}

// WithOrgPublished stamps each app with the organization's published
// admission.input version (0 when signed out or nothing is published) and
// marks it stale when the app runs an older one.
func WithOrgPublished(apps []ServedApp, published int64) []ServedApp {
	out := make([]ServedApp, len(apps))
	for i, a := range apps {
		a.OrgPublishedVersion = published
		a.Stale = published > 0 && a.PolicyVersion < published
		out[i] = a
	}
	return out
}
