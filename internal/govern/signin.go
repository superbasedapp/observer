package govern

import (
	"context"
	"fmt"
	"strings"
)

// signin.go is the one accessor for "is this machine signed in to an
// organization" (apps seam build contract 2.8) and the app-only posture
// gate (2.10). Pure: the enrolment row is read by the caller-supplied
// loader (cmd/observer passes store.LoadEnrolment through a closure).

// EnrolmentFacts are the enrolment row fields SignInState reads.
type EnrolmentFacts struct {
	OrgName      string
	DashboardURL string
	Tenancy      string
}

// EnrolmentLoader returns the machine's enrolment, or ok=false when the
// machine is not enrolled (not an error).
type EnrolmentLoader func(ctx context.Context) (facts EnrolmentFacts, ok bool, err error)

// SignIn is the machine's sign-in state. An SDK key on the machine
// (`observer sdk sign-in`) is a separate fact and never makes it signed in.
type SignIn struct {
	SignedIn     bool   `json:"signed_in"`
	Managed      bool   `json:"managed"`
	OrgName      string `json:"org_name,omitempty"`
	DashboardURL string `json:"dashboard_url,omitempty"`
}

// SignInState resolves the sign-in state from the enrolment row: signed in
// when a row exists, managed when its tenancy is managed. A nil loader is a
// signed-out machine.
func SignInState(ctx context.Context, load EnrolmentLoader) (SignIn, error) {
	if load == nil {
		return SignIn{}, nil
	}
	f, ok, err := load(ctx)
	if err != nil {
		return SignIn{}, fmt.Errorf("govern.SignInState: %w", err)
	}
	if !ok {
		return SignIn{}, nil
	}
	return SignIn{
		SignedIn:     true,
		Managed:      strings.TrimSpace(f.Tenancy) == TenancyManaged,
		OrgName:      f.OrgName,
		DashboardURL: f.DashboardURL,
	}, nil
}

// AppsOnlyPinKey is the node.governance settings pin by which an
// organization allows app-only mode on a managed machine: a pinned
// observer.apps_only (either value) means the org decided the posture, and
// true lets the machine run AI Apps only.
const AppsOnlyPinKey = "observer.apps_only"

// AppsOnlyAllowed reports whether this machine may run app-only (apps seam
// 2.10, decision D5): always on an individual or ungoverned machine; on a
// managed machine only when the signed governance pins observer.apps_only =
// true, so app-only is never a capture escape (ledger APPSEAM-6).
func (e Effective) AppsOnlyAllowed() bool {
	if !e.Managed {
		return true
	}
	v, ok := e.Pinned[AppsOnlyPinKey].(bool)
	return ok && v
}
