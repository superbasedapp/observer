package api

import (
	"context"
	"net/http"
)

// device_account.go is the device-API twin of the console's account pages
// (T10 web/CLI parity, 2026-12-06): every console view or action that had no
// /v1 route gets one here, so `observer cloud ...` can do with the device's
// own credential what the signed-in console does in the browser.
//
// A twin never reimplements a page. It runs the console route's OWN handler
// behind the device middleware (authenticate: bearer, proof of possession,
// jti replay, the per-IP and the shared per-account rate limits) instead of
// portalAuth (cookie, CSRF, Origin), with the verified device principal's
// account as the console principal. So the account scope, every role check
// (owner/admin), every refusal and every audit row are the console's own by
// construction. What a device can NOT carry is a browser session, and every
// session-bound proof fails closed on a twin:
//
//   - a second factor used "in this session" (the org sign-in policy change):
//     a twin has no session, so portalmfa refuses with passkey_signin_required;
//   - a WorkOS step-up authorization (org deletion): those are minted for one
//     browser session, so a twin never presents one (the step-up table then
//     asks for the step-up in the console); the dev-auth broker credential
//     re-presentation still works, exactly as in the console;
//   - a fresh passkey use for org deletion: none on a twin.
//
// Exports keep their existing device routes (POST /v1/export, GET
// /v1/exports/{id}, device PoP is their strong factor since W6d); only the
// list is new. Devices keep GET /v1/devices and DELETE /v1/devices/{id}.
//
// Every twin is a literal mux registration (retired_test.go scans them) and
// is kept when the personal plane retires, like its console route.

// deviceTwinKey marks a request served by a device twin of a console route.
const deviceTwinKey ctxKey = 11

// isDeviceTwin reports whether the request came in through a device twin.
func isDeviceTwin(ctx context.Context) bool {
	v, _ := ctx.Value(deviceTwinKey).(bool)
	return v
}

// mountDeviceAccount registers the twins on mux.
func (s *Server) mountDeviceAccount(mux *http.ServeMux) {
	// Organizations page and one organization (portal_orgs*.go).
	mux.Handle("POST /v1/orgs", s.deviceTwin(s.handlePortalCreateTeam))
	mux.Handle("GET /v1/orgs/slug-availability", s.deviceTwin(s.handlePortalSlugAvailability))
	mux.Handle("GET /v1/orgs/{id}", s.deviceTwin(s.handlePortalGetOrg))
	mux.Handle("PATCH /v1/orgs/{id}", s.deviceTwin(s.handlePortalRenameOrg))
	mux.Handle("GET /v1/orgs/{id}/billing", s.deviceTwin(s.handlePortalOrgBilling))
	// Organization deletion (portal_deletion.go).
	mux.Handle("GET /v1/orgs/{id}/deletion", s.deviceTwin(s.handlePortalOrgDeletion))
	mux.Handle("POST /v1/orgs/{id}/deletion", s.deviceTwin(s.handlePortalOrgDeletionRequest))
	mux.Handle("DELETE /v1/orgs/{id}/deletion", s.deviceTwin(s.handlePortalOrgDeletionCancel))
	// Organization sign-in policy (portalmfa.go).
	mux.Handle("GET /v1/orgs/{id}/signin-policy", s.deviceTwin(s.handlePortalOrgSigninPolicy))
	mux.Handle("PUT /v1/orgs/{id}/signin-policy", s.deviceTwin(s.handlePortalSetOrgSigninPolicy))
	// Account billing and the account deletion precheck.
	mux.Handle("GET /v1/billing", s.deviceTwin(s.handlePortalBilling))
	mux.Handle("GET /v1/account/deletion-precheck", s.deviceTwin(s.handlePortalAccountDeletionPrecheck))
	// Privacy page: the export list (create and download are device routes).
	mux.Handle("GET /v1/exports", s.deviceTwin(s.handlePortalExportList))
	// Connect page: the machines connected to the account.
	mux.Handle("GET /v1/connect/machines", s.deviceTwin(s.handlePortalConnectMachines))
}

// deviceTwin serves a console handler to a device: authenticate verifies the
// device credential, then the handler runs with the device's account as its
// console principal and no browser session (so nothing session-bound can be
// satisfied, see the file comment).
func (s *Server) deviceTwin(h http.HandlerFunc) http.Handler {
	return s.authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := principalFrom(r.Context())
		if !ok || p.AccountID == "" {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid or expired token")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		ctx := context.WithValue(r.Context(), portalPrincipalKey, portalPrincipal{AccountID: p.AccountID})
		ctx = context.WithValue(ctx, deviceTwinKey, true)
		h(w, r.WithContext(ctx))
	}))
}
