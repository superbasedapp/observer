//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// security_assess_reopen.go is the undo of a close from a replay (lane A6): a
// person who closed a finding with "Not reproduced by one replay" can open its
// row again. It reads no new data and writes through the store's one status
// seam (ReopenSecFindingByReplayClose), so the row gets a reopened event that
// records who sent it. Like the close it is decided by the held-launch confirm
// rule (an agent's process, or one inside a box, is refused; an unidentified
// sender is allowed and recorded as such), and the route sits behind the same
// confirm token.
//
//	POST /api/security/assessments/reopen {run, finding}

// The refusal codes of the reopen route.
const (
	// codeReopenAgent is the refusal of a reopen an agent asked for.
	codeReopenAgent = "agent_cannot_reopen"
	// codeReopenNotClosed is the refusal of a reopen of a row that is not closed
	// by a replay now (it is open, or closed some other way).
	codeReopenNotClosed = "not_closed_by_replay"
)

// securityAssessReopenBodyMax bounds the body of a reopen.
const securityAssessReopenBodyMax = 4 << 10

// handleSecurityAssessReopen serves /api/security/assessments/reopen.
func (s *Server) handleSecurityAssessReopen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireJSONConfirm(w, r) {
		return
	}
	sender, ok := s.passSender(w, r, reopenVerb)
	if !ok {
		return
	}
	var body securityAssessCloseBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securityAssessReopenBodyMax)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	finding, ok := replayFindingID(body.Finding)
	if !ok {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "name the finding to reopen by its id", "code": codeReplayBadFinding})
		return
	}
	ctx := r.Context()
	run, _, found, err := s.securityAssessRunRoot(ctx, body.Run)
	if err != nil {
		s.writeSecurityAssessRunErr(w, err)
		return
	}
	if !found {
		http.Error(w, "unknown run", http.StatusNotFound)
		return
	}
	side := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)).Side()
	e, ok := s.securityAssessCloseEnv(run, side)
	if !ok {
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "This run has no stored result, so none of its findings was closed from a replay or a newer test.", "code": codeReopenNotClosed})
		return
	}
	redact, _ := securityAssessRedactorOf(s.securityAssessConfig())
	st, row, _, err := e.state(ctx, finding, redact)
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "the findings store could not be read", "code": "store_unreadable"})
		return
	}
	if st.Closed == nil {
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": notClosedFromWords(run), "code": codeReopenNotClosed})
		return
	}
	reopened, err := e.st.ReopenSecFindingByReplayClose(ctx, row.ID, sender, time.Now())
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "the finding could not be reopened", "code": "store_failed"})
		return
	}
	if !reopened {
		// Another click or another surface changed the row between the read and
		// the move; the single-statement check refused it.
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": notClosedFromWords(run), "code": codeReopenNotClosed})
		return
	}
	after, _, _, err := e.state(ctx, finding, redact)
	if err != nil {
		after = securityAssessCloseJS{Finding: finding, Status: "open"}
	}
	writeJSON(w, map[string]any{"close": after})
}

// notClosedFromWords is the sentence for a reopen of a finding that is not closed
// by the thing this run's findings are closed from now: a replay for an agent's
// pen test, a newer test for an API access test.
func notClosedFromWords(run secassesssvc.Run) string {
	if run.IsAPITest() {
		return "This finding is not closed from a newer test now, so there is nothing to reopen here."
	}
	return "This finding is not closed from a replay now, so there is nothing to reopen here."
}
