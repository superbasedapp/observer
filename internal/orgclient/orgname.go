package orgclient

import (
	"context"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// noteOrgName adopts a renamed organization's display name from an accepted
// push (T-862, orgcontract.PushResponse.OrgName). The enrolment used to record
// the name only at enrol time (Enroll), so an org an admin renamed afterwards
// kept its old label on every enrolled node until each one enrolled again.
//
// Best-effort and label-only, like every push-response seam: an absent name
// (an older server) or one that fails orgcontract.OrgNameProblem is ignored,
// and a store failure never fails an accepted push. The write is bound to the
// enrolment's own org id (store.SetEnrolmentOrgName).
func (c *Client) noteOrgName(ctx context.Context, resp *orgcontract.PushResponse, enr *store.Enrolment) {
	if resp == nil || enr == nil {
		return
	}
	name := strings.TrimSpace(resp.OrgName)
	if name == "" || name == enr.OrgName {
		return
	}
	if problem := orgcontract.OrgNameProblem(name); problem != "" {
		c.logger.Debug("org push: ignoring an unusable organization name", "reason", problem)
		return
	}
	changed, err := c.store.SetEnrolmentOrgName(ctx, enr.OrgID, name)
	if err != nil {
		c.logger.Warn("org push: recording the organization's new name failed", "err", err)
		return
	}
	if changed {
		c.logger.Info("organization renamed", "from", enr.OrgName, "to", name, "org_id", enr.OrgID)
	}
}

// noteOwnerManaged records whether the enrolment's organization is the
// developer's own, as an accepted push restates it
// (orgcontract.PushResponse.OwnerManaged; finding F12). A machine that
// enrolled before the node stored the fact (agent migration 261) heals here,
// and the daemon's next governance refresh picks the matching managed
// defaults (govern.Grant.OwnerManaged). This copy is unsigned: for the
// policy-family decision it can only lower an owner to a team, never raise
// one (the owner class also needs the grant's signed owner_managed,
// POLICY-OWNER-1).
//
// Best-effort like noteOrgName: an absent value (an older server, or a push
// whose org-kind read failed) changes nothing, an unchanged one writes
// nothing, and a store failure never fails an accepted push. The write is
// bound to the enrolment's own org id (store.SetEnrolmentOwnerManaged).
func (c *Client) noteOwnerManaged(ctx context.Context, resp *orgcontract.PushResponse, enr *store.Enrolment) {
	if resp == nil || resp.OwnerManaged == nil || enr == nil || *resp.OwnerManaged == enr.OwnerManaged {
		return
	}
	changed, err := c.store.SetEnrolmentOwnerManaged(ctx, enr.OrgID, *resp.OwnerManaged)
	if err != nil {
		c.logger.Warn("org push: recording whether the organization is your own failed", "err", err)
		return
	}
	if changed {
		c.logger.Info("organization ownership recorded", "owner_managed", *resp.OwnerManaged, "org_id", enr.OrgID)
	}
}
