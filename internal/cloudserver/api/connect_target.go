package api

import (
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	"github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// connect_target.go names the state of the dashboard an approval chose
// (NEWORG round 2): target_state on a connect request view and on the
// account home's machines. The portal waits, with no link, only for a
// dashboard that is really being set up; any other state that is not active
// keeps the page as it was before the wait existed.

// Approval dashboard states (target_state), a closed vocabulary.
const (
	// connectTargetActive: the dashboard answers (the cloud reads the org
	// active).
	connectTargetActive = "active"
	// connectTargetProvisioning: the dashboard is being set up and its
	// create is moving (connectTargetWaitStages).
	connectTargetProvisioning = "provisioning"
	// connectTargetUnavailable: anything else. The org is suspended, on its
	// way out or gone, the account is no longer a member, or the create is
	// parked. A read that fails is an error, never this state.
	connectTargetUnavailable = "unavailable"
)

// connectTargetWaitStages are the create stages (provisioningRules) of a
// dashboard really being set up: queued, being sent, retried, waiting for
// host capacity, or created and finishing. A parked ("failed") create is
// not waited for; a create that cannot be read is an error of the read
// (connectTargets.state), not a stage.
var connectTargetWaitStages = []string{"queued", "creating", "retrying", "waitlisted", "finishing"}

// connectTargetFacts is what the cloud knows of an approval's dashboard,
// read through the approving account's membership.
type connectTargetFacts struct {
	member bool
	status platformcontract.TenantState
	// stage is the create stage of an org still provisioning.
	stage string
}

// connectTargetStateRules name an approval dashboard's state, walked
// top-down, first match wins; the last row matches everything. One test
// case per row (connect_target_internal_test.go).
var connectTargetStateRules = []struct {
	state string
	match func(f connectTargetFacts) bool
}{
	{connectTargetActive, func(f connectTargetFacts) bool {
		return f.member && f.status == platformcontract.StateActive
	}},
	{connectTargetProvisioning, func(f connectTargetFacts) bool {
		return f.member && f.status == platformcontract.StateProvisioning && slices.Contains(connectTargetWaitStages, f.stage)
	}},
	{connectTargetUnavailable, func(connectTargetFacts) bool { return true }},
}

// connectTargetStateOf walks connectTargetStateRules.
func connectTargetStateOf(f connectTargetFacts) string {
	for _, r := range connectTargetStateRules {
		if r.match(f) {
			return r.state
		}
	}
	return connectTargetUnavailable // unreachable: the last row matches everything
}

// connectTargets reads approval dashboards' states for one account, each
// org once per HTTP request.
type connectTargets struct {
	s         *Server
	r         *http.Request
	accountID string
	seen      map[string]string
}

// state returns orgID's state as accountID sees it. An error is a failed
// read, of the org or of its create (never cached): the caller decides
// (connectStateOnError on a request view; on the account home that row
// loses its state and link).
func (t *connectTargets) state(orgID string) (string, error) {
	if st, ok := t.seen[orgID]; ok {
		return st, nil
	}
	var f connectTargetFacts
	o, err := t.s.store.GetOrg(t.r.Context(), t.accountID, orgID)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return "", fmt.Errorf("connect target %s: %w", orgID, err)
	default:
		f.member, f.status = true, o.Status
		if o.Status == platformcontract.StateProvisioning {
			p, _, _, err := t.s.provisioningRead(t.r, t.accountID, o)
			if err != nil {
				return "", fmt.Errorf("connect target %s: create status: %w", orgID, err)
			}
			f.stage = p.Stage
		}
	}
	st := connectTargetStateOf(f)
	if t.seen == nil {
		t.seen = map[string]string{}
	}
	t.seen[orgID] = st
	return st, nil
}
