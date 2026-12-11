package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/orgdeletion"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// staffdeletions.go: the staff console's twins of three `observer-cloud`
// verbs that had none (T18.3b, Rahul 2026-12-07: "anything that we do on
// console, we should also be able to do via the web UI"). Each route calls
// the function its verb calls, never a second implementation:
//
//	GET  /staff/api/staff/{id}/credentials     `staff credentials`
//	     store.ListStaffCredentials (staff.read, admin)
//	GET  /staff/api/orgs/{id}/deletion/dry-run `deletions dry-run`
//	     orgdeletion.DryRun over the staff login's read of the org
//	     (store.ReadStaffOrgDeletionPreview; deletions.read)
//	POST /staff/api/deletions/{id}/resume      `deletions resume`
//	     store.ResumeDeletion (deletions.resume: ops and admin, a fresh
//	     passkey, CSRF, Origin, a reason, a staff_actions row)

// staffCredentialStore is the staff store's passkey list.
type staffCredentialStore interface {
	ListStaffCredentials(ctx context.Context, staffID string) ([]store.StaffCredential, error)
}

// staffDeletionPreviewStore is the staff login's read of one org's deletion.
type staffDeletionPreviewStore interface {
	ReadStaffOrgDeletionPreview(ctx context.Context, orgID string) (store.StaffOrgDeletionPreview, error)
}

// staffDeletionResumeStore is the one resume.
type staffDeletionResumeStore interface {
	ResumeDeletion(ctx context.Context, in store.DeletionResume) (store.ResumedDeletion, error)
}

func (s *Server) hasStaffCredentialStore() bool {
	_, ok := s.staff.db.(staffCredentialStore)
	return ok
}

func (s *Server) hasStaffDeletionPreviewStore() bool {
	_, ok := s.staff.db.(staffDeletionPreviewStore)
	return ok
}

func (s *Server) hasStaffDeletionResumeStore() bool {
	_, ok := s.staff.db.(staffDeletionResumeStore)
	return ok
}

// staffCredentialJSON is one passkey on the console: the public facts only
// (no public key, no AAGUID, no counter).
type staffCredentialJSON struct {
	CredentialID string   `json:"credential_id"`
	Label        string   `json:"label"`
	Transports   []string `json:"transports"`
	Active       bool     `json:"active"`
	CreatedAt    string   `json:"created_at"`
	LastUsedAt   string   `json:"last_used_at,omitempty"`
	RevokedAt    string   `json:"revoked_at,omitempty"`
}

// handleStaffCredentials is GET /staff/api/staff/{id}/credentials: one staff
// member's passkeys, revoked ones included, oldest first, with how many are
// active (the console says to register a backup below two, as the CLI does).
// Revoking stays the operator's recovery path (`staff revoke-credential`).
func (s *Server) handleStaffCredentials(w http.ResponseWriter, r *http.Request) {
	cs, ok := s.staff.db.(staffCredentialStore)
	if !ok {
		writeErr(w, http.StatusNotImplemented, "not_available", "the passkey list is not available on this store")
		return
	}
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "no such staff member")
		return
	}
	creds, err := cs.ListStaffCredentials(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "no such staff member")
		return
	case err != nil:
		s.log.Error("cloudserver/api: staff credentials", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not read the passkeys")
		return
	}
	out := make([]staffCredentialJSON, 0, len(creds))
	active := 0
	for _, c := range creds {
		if c.Active() {
			active++
		}
		transports := c.Transports
		if transports == nil {
			transports = []string{}
		}
		out = append(out, staffCredentialJSON{
			CredentialID: hex.EncodeToString(c.ID), Label: c.Label, Transports: transports, Active: c.Active(),
			CreatedAt: rfc3339(c.CreatedAt), LastUsedAt: optTime(c.LastUsedAt), RevokedAt: optTime(c.RevokedAt),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"staff_id": id, "credentials": out, "active": active})
}

// staffDryRunRequestJSON is the open request of a dry run (no requesting
// account).
type staffDryRunRequestJSON struct {
	RequestID     string `json:"request_id"`
	State         string `json:"state"`
	Step          string `json:"step"`
	Origin        string `json:"origin"`
	PurgeAfter    string `json:"purge_after,omitempty"`
	PurgeGen      int64  `json:"purge_gen"`
	Attempts      int    `json:"attempts"`
	StepEnteredAt string `json:"step_entered_at,omitempty"`
}

// handleStaffDeletionDryRun is GET /staff/api/orgs/{id}/deletion/dry-run:
// what the deletion driver would do with this org now, through
// orgdeletion.DryRun (the function `observer-cloud deletions dry-run` runs).
// It writes nothing. The staff answer names whether the org has a
// subscription, never its Paddle id, and not whether the worker's billing
// seam is wired (the staff process cannot see the worker's key; a missing
// key blocks at cancel_billing as billing_seam_unwired, which the queue
// shows).
func (s *Server) handleStaffDeletionDryRun(w http.ResponseWriter, r *http.Request) {
	ps, ok := s.staff.db.(staffDeletionPreviewStore)
	if !ok {
		writeErr(w, http.StatusNotImplemented, "not_available", "the deletion dry run is not available on this store")
		return
	}
	orgID := r.PathValue("id")
	if _, err := uuid.Parse(orgID); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "no such org")
		return
	}
	facts, err := ps.ReadStaffOrgDeletionPreview(r.Context(), orgID)
	if err != nil {
		s.log.Error("cloudserver/api: staff deletion dry run", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not read the org")
		return
	}
	if !facts.Facts.Found {
		writeErr(w, http.StatusNotFound, "not_found", "no such org")
		return
	}
	p, err := orgdeletion.DryRun(r.Context(), facts, orgID, time.Time{}, s.now(), false)
	if err != nil {
		s.log.Error("cloudserver/api: staff deletion dry run", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not run the dry run")
		return
	}
	steps := make([]string, 0, len(p.Steps))
	for _, st := range p.Steps {
		steps = append(steps, string(st))
	}
	var req *staffDryRunRequestJSON
	if p.Request != nil {
		req = &staffDryRunRequestJSON{
			RequestID: p.Request.RequestID, State: p.Request.State, Step: string(p.Request.Step), Origin: string(p.Request.Origin),
			PurgeAfter: rfc3339(p.Request.PurgeAfter), PurgeGen: p.Request.PurgeGen, Attempts: p.Request.Attempts,
			StepEnteredAt: rfc3339(p.Request.StepEnteredAt),
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"org_id":        p.OrgID,
		"kind":          p.Facts.Kind,
		"status":        p.Facts.Status,
		"lifecycle_gen": p.Facts.Gen,
		"host_id":       p.Facts.HostID,
		"subscription": map[string]any{
			"present": p.Facts.Subscription.ID != "",
			"status":  p.Facts.Subscription.Status,
			"live":    p.Facts.Subscription.Live(),
		},
		"will_cancel_subscription": p.WillCancelSubscription,
		"cooling_off_seconds":      int64(p.Window / time.Second),
		"request":                  req,
		"steps":                    steps,
	})
}

// staffResumeBody is POST /staff/api/deletions/{id}/resume's body.
type staffResumeBody struct {
	Reason string `json:"reason"`
	// SkipDeactivationWait moves a follow-up blocked at await_deactivate on
	// (the staff member's decision that the remaining deactivations will
	// not be acked), as `deletions resume --skip-deactivation-wait`.
	SkipDeactivationWait bool `json:"skip_deactivation_wait"`
}

// handleStaffDeletionResume is POST /staff/api/deletions/{id}/resume: clear
// a blocked org deletion or account follow-up once its reason is fixed,
// through store.ResumeDeletion (the function `observer-cloud deletions
// resume` calls), which logs it in staff_actions in the same transaction.
// staffAuth has already checked the role, the passkey's freshness, the CSRF
// header and the Origin.
func (s *Server) handleStaffDeletionResume(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.staff.db.(staffDeletionResumeStore)
	if !ok {
		writeErr(w, http.StatusNotImplemented, "not_available", "resuming a deletion is not available on this store")
		return
	}
	p, _ := staffPrincipalFrom(r.Context())
	var body staffResumeBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	reason, err := staffauth.ValidateReason(body.Reason)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "reason_required", "a reason is required for every staff change: "+err.Error())
		return
	}
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "no blocked deletion with that id")
		return
	}
	got, err := rs.ResumeDeletion(r.Context(), store.DeletionResume{
		RequestID: id, SkipWait: body.SkipDeactivationWait, StaffID: p.StaffID, Reason: reason, Now: s.now(),
	})
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, got)
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "no blocked deletion with that id")
	default:
		s.log.Error("cloudserver/api: staff deletion resume", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not resume the deletion")
	}
}
