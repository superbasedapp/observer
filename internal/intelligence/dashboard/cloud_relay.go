package dashboard

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
)

// cloud_relay.go is the dashboard side of the sealed cloud-session relay
// (lane CCP-C; docs/cloud-sessions.md "Individual delivery through the sealed
// relay"): the "Add to Claude" card's routes. Like every cloud action here it
// links nothing from the cloud network lane: each route runs one
// `observer cloud relay <verb> --json` through the injected
// CloudCommandRunner (cloud_account.go's zero-egress rule) and relays the
// child's JSON answer.
//
// The consent gate: POST /api/cloud/relay/enable carries the consent text
// version the page showed, and the route refuses (409) any version but the
// current one (cloudrelay.ConsentVersion) BEFORE the child runs, so the relay
// cannot be turned on without the consent screen of the current text. The
// child records the acceptance in the node's relay state; the pull lane stays
// off until it does (cloudrelay.PullAllowed).
//
// All routes are CapabilityLocal: turning the relay on returns the put token
// once (Cache-Control: no-store), a remote viewer has no business seeing it.

// cloudRelayTimeout bounds one relay child (a register or a pull of a few
// batches).
const cloudRelayTimeout = 2 * time.Minute

// registerCloudRelayRoutes registers the relay card's routes.
func (s *Server) registerCloudRelayRoutes(reg func(pattern string, cap Capability, section Section, h http.HandlerFunc)) {
	reg("/api/cloud/relay", CapabilityLocal, SectionSettings.WithSettings("cloud"), s.handleCloudRelayStatus)
	reg("/api/cloud/relay/enable", CapabilityLocal, SectionSettings.WithSettings("cloud"), s.handleCloudRelayEnable)
	reg("/api/cloud/relay/disable", CapabilityLocal, SectionSettings.WithSettings("cloud"), s.handleCloudRelayDisable)
	reg("/api/cloud/relay/pull", CapabilityLocal, SectionSettings.WithSettings("cloud"), s.handleCloudRelayPull)
}

// CloudRelayEnableRequest is the body of POST /api/cloud/relay/enable.
type CloudRelayEnableRequest struct {
	// ConsentVersion is the consent text version the page showed and the
	// owner accepted.
	ConsentVersion string `json:"consent_version"`
	// Rotate makes a new relay key and token.
	Rotate bool `json:"rotate"`
}

// cloudRelayChildJSON extracts the child's JSON answer: the last output line
// that is a JSON object (startup notices and warnings may precede it).
func cloudRelayChildJSON(output string) json.RawMessage {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if strings.HasPrefix(l, "{") && json.Valid([]byte(l)) {
			return json.RawMessage(l)
		}
	}
	return nil
}

// runCloudRelay runs one relay child and writes its JSON (or the failure).
func (s *Server) runCloudRelay(w http.ResponseWriter, r *http.Request, args []string, noStore bool) {
	c, ok := s.cloudAccountSeams(w)
	if !ok {
		return
	}
	output, ok2, exitErr := c.RunOnce(r.Context(), "relay", append(args, "--json"), cloudRelayTimeout)
	body := cloudRelayChildJSON(output)
	if noStore {
		w.Header().Set("Cache-Control", "no-store")
	}
	if !ok2 && body == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "exit_error": exitErr})
		return
	}
	if !ok2 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "exit_error": exitErr, "result": body})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "result": body})
}

// handleCloudRelayStatus serves GET /api/cloud/relay: the relay's local state
// (no network) plus the consent text the card shows.
func (s *Server) handleCloudRelayStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	s.runCloudRelay(w, r, []string{"status"}, false)
}

// handleCloudRelayEnable serves POST /api/cloud/relay/enable.
func (s *Server) handleCloudRelayEnable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req CloudRelayEnableRequest
	if err := cloudDecodeJSON(r, &req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.ConsentVersion != cloudrelay.ConsentVersion {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": false, "error": "consent_required",
			"message":                 "show the current relay consent text and accept it to turn the relay on",
			"current_consent_version": cloudrelay.ConsentVersion,
		})
		return
	}
	args := []string{"enable", "--consent", req.ConsentVersion}
	if req.Rotate {
		args = append(args, "--rotate")
	}
	s.runCloudRelay(w, r, args, true)
}

// handleCloudRelayDisable serves POST /api/cloud/relay/disable.
func (s *Server) handleCloudRelayDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	s.runCloudRelay(w, r, []string{"disable"}, false)
}

// handleCloudRelayPull serves POST /api/cloud/relay/pull ("Collect now").
func (s *Server) handleCloudRelayPull(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	s.runCloudRelay(w, r, []string{"pull"}, false)
}
