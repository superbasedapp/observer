package api

import (
	"context"
	"net/http"
)

// staffoperator.go serves the staff console's READ screens to the operator's
// `observer-cloud staff ...` verbs on the cloud box (T10 web/CLI parity,
// cmd/observer-cloud staffparity_test.go). The verbs run the screen's own
// handler in process, through the same staff store login the existing
// operator verbs use (`staff team-allowlist`, `deletions status`), so the data
// and its shaping are the console's own. The staff session (passkey, CSRF,
// Origin, per-member rate limit) is replaced by the operator's access to the
// box and its staff database login, as for every operator verb; the operator
// holds no staff role, so the features screen lists no staff capability.
//
// Only reads are served here. The console's writes (availability inputs, the
// issue request and its cancel, an org's component toggle) are attributed to
// a staff member with a fresh passkey assertion by design (STAFF-8: the
// availability_inputs.author, availability_issue_requests.requested_by and
// signed_documents.issued_by checks admit staff:<id> only), so an operator
// verb for them is a decision on who may author a signed availability
// envelope, not a CLI wrapper; they stay on the staff console.

// staffOperatorReads is the closed set of staff routes an operator verb reads.
var staffOperatorReads = map[string]bool{
	"GET /staff/api/log":                   true,
	"GET /staff/api/availability":          true,
	"GET /staff/api/availability/preview":  true,
	"GET /staff/api/availability/document": true,
	"GET /staff/api/features":              true,
	"GET /staff/api/orgs":                  true,
	"GET /staff/api/orgs/{id}":             true,
	"GET /staff/api/orgs/{id}/components":  true,
	"GET /staff/api/assistant":             true,
	"GET /staff/api/deletions":             true,
	"GET /staff/api/team-allowlist":        true,
	"GET /staff/api/telemetry/overview":    true,
	"GET /staff/api/telemetry/models":      true,
	"GET /staff/api/telemetry/errors":      true,
	"GET /staff/api/telemetry/install":     true,
}

// StaffOperatorReadPatterns lists the routes StaffOperatorHandler serves.
func StaffOperatorReadPatterns() []string {
	out := make([]string, 0, len(staffOperatorReads))
	for p := range staffOperatorReads {
		out = append(out, p)
	}
	return out
}

// StaffOperatorHandler serves the staff console's read screens to the
// operator (see the file comment). Every other path answers 404.
func (s *Server) StaffOperatorHandler() http.Handler {
	// Mount the full staff group once on a throwaway mux, so the features
	// screen reports the routes the staff process serves.
	s.mountStaff(http.NewServeMux())
	mux := http.NewServeMux()
	for _, rt := range staffRoutes {
		if !staffOperatorReads[rt.pattern] || !s.staffRouteOn(rt) {
			continue
		}
		mux.Handle(rt.pattern, staffNoStore(s.staffOperator(rt.handler(s))))
	}
	return mux
}

// staffOperator runs next as the operator: no staff member, no role.
func (s *Server) staffOperator(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.staff.db == nil {
			writeErr(w, http.StatusServiceUnavailable, "staff_unavailable", "the staff console has no store")
			return
		}
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "operator staff verbs only read")
			return
		}
		ctx := context.WithValue(r.Context(), staffPrincipalKey, staffPrincipal{})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
