package dashapi

import (
	"context"
	"errors"

	"github.com/marmutapp/superbased-observer/internal/sectriage"
)

// securitytriage.go is the dashboard seam of the Code security page's
// sorting card (lane S4, plan docs/plans/security-gap-closure-plan-2026-12-15.md
// section 3 S4): a model sorts one project's open findings into likely
// real, cannot tell and likely false, each with a reason. cmd/observer
// injects the funcs (security_triage.go), so the dashboard never links the
// judge client.

// The refusals the seam returns, wrapped; the dashboard maps each to its
// status with errors.Is.
var (
	// ErrTriageNotSelected: security.feedback is not selected on this node.
	ErrTriageNotSelected = errors.New("the security.feedback component is not selected")
	// ErrTriageNoJudge: no model is configured under [observability.judge].
	ErrTriageNoJudge = errors.New("no model is configured under [observability.judge]")
	// ErrTriageNotAccepted: sorting is not turned on for the configured
	// model and address.
	ErrTriageNotAccepted = errors.New("sorting is not turned on for this model")
	// ErrTriageBusy: a sorting run is already running.
	ErrTriageBusy = errors.New("a sorting run is already running")
)

// TriageState is the sorting card's state: whether security.feedback is
// selected, the configured model and where it sends code, whether sorting
// is turned on for that model (when, where), the accept text, the release
// gate and the run in progress.
type TriageState struct {
	Selected bool `json:"selected"`
	// NotBuilt is set when the judge client (component judge.client) is
	// left out of this build: nothing can be sorted, whatever is set.
	NotBuilt   bool   `json:"not_built,omitempty"`
	Model      string `json:"model,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	Hosting    string `json:"hosting,omitempty"`
	Accepted   bool   `json:"accepted"`
	AcceptedAt string `json:"accepted_at,omitempty"`
	AcceptedOn string `json:"accepted_on,omitempty"`
	// AcceptText is what turning it on accepts ("" with no model).
	AcceptText string `json:"accept_text,omitempty"`
	// NeededReal and LabelledReal are the release gate: sorting ships off
	// by default until LabelledReal reaches NeededReal.
	NeededReal   int  `json:"needed_real"`
	LabelledReal int  `json:"labelled_real"`
	DefaultOn    bool `json:"default_on"`
	// Running is the run in progress, if any.
	Running *sectriage.Run `json:"running,omitempty"`
}

// SecurityTriage is the sorting card's seam. State reads the selection,
// the judge and the accept; Preview shows what a run on projectRoot would
// send (nothing is sent); Last is the project's last recorded run (nil when
// none); Accept turns sorting on for the configured model (surface
// dashboard) and Revoke turns it off, stopping a run in progress before it
// returns; Start begins one run on projectRoot in the background, one at a
// time; Stop stops the run in progress, keeping its answers, and reports
// whether one was running.
type SecurityTriage struct {
	State   func(ctx context.Context) TriageState
	Preview func(ctx context.Context, projectRoot string) (sectriage.Preview, error)
	Last    func(ctx context.Context, projectRoot string) (*sectriage.Run, error)
	Accept  func(ctx context.Context) error
	Revoke  func(ctx context.Context) error
	Start   func(ctx context.Context, projectRoot string) error
	Stop    func(ctx context.Context) (bool, error)
}
