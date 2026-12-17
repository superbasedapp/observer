package dashapi

import (
	"context"
	"errors"
	"time"
)

// securitysurface.go is the dashboard seam of the Infrastructure security
// page's Domains card (component security.surface, security gap closure
// lane C3). Plain types only: the dashboard never resolves or dials;
// cmd/observer injects the funcs (security_surface_dashboard.go).

// The refusals a SecuritySurface action returns, wrapped; the dashboard
// maps each to its status with errors.Is.
var (
	// ErrSurfaceNotSelected: security.surface is not selected on this node.
	ErrSurfaceNotSelected = errors.New("the security.surface component is not selected")
	// ErrSurfaceBadRequest: the domain, host or action was refused.
	ErrSurfaceBadRequest = errors.New("the request was refused")
	// ErrSurfaceBusy: a run is already going.
	ErrSurfaceBusy = errors.New("a domain run is already going")
)

// SurfaceHost is one host of a domain and its last run.
type SurfaceHost struct {
	Host    string `json:"host"`
	Ticked  bool   `json:"ticked"`
	State   string `json:"state,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Address string `json:"address,omitempty"`
	// Ports are the open web ports of the last run ("443/https").
	Ports []string `json:"ports,omitempty"`
	// NoAnswer are the ports that did not answer at all in the last run:
	// older findings there stay open.
	NoAnswer []int `json:"no_answer,omitempty"`
	Requests int   `json:"requests,omitempty"`
	Findings int   `json:"findings,omitempty"`
}

// SurfaceRecorded is one engine's record of the last run.
type SurfaceRecorded struct {
	Driver   string `json:"driver"`
	Outcome  string `json:"outcome"`
	Findings int    `json:"findings"`
	New      int    `json:"new"`
	Closed   int    `json:"closed"`
	Complete bool   `json:"complete"`
}

// SurfaceDomain is one domain the person added.
type SurfaceDomain struct {
	Name   string `json:"name"`
	Method string `json:"method"`
	// ProofName and ProofValue are what to publish (the TXT record's name,
	// or the file's URL, and the value).
	ProofName  string        `json:"proof_name"`
	ProofValue string        `json:"proof_value"`
	AcceptedAt time.Time     `json:"accepted_at"`
	Hosts      []SurfaceHost `json:"hosts"`
	// Found are names seen in certificates or certificate logs that are not
	// added: listed, never checked.
	Found []string `json:"found,omitempty"`
	// Last run.
	LastRun      *time.Time        `json:"last_run,omitempty"`
	Proven       bool              `json:"proven"`
	ProofDetail  string            `json:"proof_detail,omitempty"`
	LimitStopped bool              `json:"limit_stopped,omitempty"`
	Stopped      bool              `json:"stopped,omitempty"`
	Ticks        []string          `json:"ticks,omitempty"`
	Recorded     []SurfaceRecorded `json:"recorded,omitempty"`
}

// SurfaceRunning is the run going now.
type SurfaceRunning struct {
	Domain    string    `json:"domain"`
	Started   time.Time `json:"started"`
	HostsDone int       `json:"hosts_done"`
	Hosts     int       `json:"hosts"`
	Stopping  bool      `json:"stopping"`
}

// SurfaceState is the Domains card's state.
type SurfaceState struct {
	Compiled bool `json:"compiled"`
	Selected bool `json:"selected"`
	// Beta is the sentence that marks the check as beta (secsurface.BetaNote).
	Beta string `json:"beta,omitempty"`
	// Error is a domains file that could not be read (in words).
	Error   string          `json:"error,omitempty"`
	Domains []SurfaceDomain `json:"domains"`
	Running *SurfaceRunning `json:"running,omitempty"`
	// RatePerSecond and PerHost are the limits in force.
	RatePerSecond float64 `json:"rate_per_second"`
	PerHost       int     `json:"per_host"`
	// Nuclei says whether the two nuclei ticks can run here, and why not.
	NucleiAvailable bool   `json:"nuclei_available"`
	NucleiReason    string `json:"nuclei_reason,omitempty"`
	// CertSpotter: the person's own key is set (never the key itself).
	CertSpotter bool `json:"certspotter"`
	// TemplatesInstalled: the pinned nuclei templates are installed and
	// match their digest.
	TemplatesInstalled bool `json:"templates_installed"`
	// TemplatesInstalling: the pinned nuclei templates are being downloaded.
	TemplatesInstalling bool `json:"templates_installing,omitempty"`
	// AcceptText is what a person accepts for each domain they add.
	AcceptText string `json:"accept_text"`
	// Fixes are the card's reasons with their fixes (the component, nuclei,
	// the templates).
	Fixes []Fix `json:"fixes"`
	// NucleiInstalling: the pinned nuclei release is being downloaded.
	NucleiInstalling bool `json:"nuclei_installing,omitempty"`
	// NucleiAcceptText is what the person accepts before nuclei is
	// downloaded (its size and source).
	NucleiAcceptText string `json:"nuclei_accept_text,omitempty"`
}

// SurfaceAction is one change or run the person made on the card: Action
// is add_domain (Domain, Method, Accept), remove_domain, add_host,
// remove_host, tick, untick (Domain, Host), prove (Domain), run (Domain,
// Ticks), stop, install_templates, certspotter_set (Key) or
// certspotter_remove.
type SurfaceAction struct {
	Action string   `json:"action"`
	Domain string   `json:"domain,omitempty"`
	Host   string   `json:"host,omitempty"`
	Method string   `json:"method,omitempty"`
	Accept bool     `json:"accept,omitempty"`
	Ticks  []string `json:"ticks,omitempty"`
	// Key is the person's own Cert Spotter key (certspotter_set only). It
	// goes to the keychain and is never echoed, stored elsewhere or logged.
	Key string `json:"key,omitempty"`
	// RatePerSecond and PerHost are set_limits' new limits.
	RatePerSecond float64 `json:"rate_per_second,omitempty"`
	PerHost       int     `json:"per_host,omitempty"`
}

// SurfaceActionResult is the answer to an action.
type SurfaceActionResult struct {
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

// SecuritySurface is the Domains card's seam. Nil answers 404 on
// /api/security/surface*.
type SecuritySurface struct {
	State  func(ctx context.Context) SurfaceState
	Action func(ctx context.Context, a SurfaceAction) (SurfaceActionResult, error)
}
