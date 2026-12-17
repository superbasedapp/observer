package dashboard

import (
	"encoding/json"
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/callerid"
	"github.com/marmutapp/superbased-observer/internal/dashauth"
)

// owner_guard.go is the dashboard's owner check (security ledger PSA-1,
// review item H1 of docs/audits/platform-surface-area-review-2026-12-14.md).
// The loopback listener is reachable by every process on the machine,
// including another OS account's on a shared host, so on every write from
// a local peer (an unsafe method, a WebSocket upgrade or a path under /ws/:
// callerMutates) it reads which account owns the client end of the
// connection (Options.PeerOwner, the daemon's internal/peerproc.Owner) and
// lets internal/dashauth.Decide judge it, whether or not an Observer box is
// live: another account's socket is refused, the daemon's own account and a
// privileged one (root, LocalSystem) pass, and an owner that cannot be read
// gets the platform's row of dashauth.UnknownRule. With
// [dashboard].require_client_token on, a non-browser write must also carry
// the per-install client token. Reads pass untouched. It rides outside the
// caller check on both branches of guardedHandler, so it covers every route
// by construction (TestOwnerGuardCoversEveryRoute).

// ownerGuard wraps next with the owner check; with no lookup it returns
// next unchanged.
func (s *Server) ownerGuard(next http.Handler) http.Handler {
	owner := s.opts.PeerOwner
	if owner == nil {
		return next
	}
	platform, required, token := s.opts.PeerPlatform, s.opts.RequireClientToken, s.opts.ClientToken
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		presented := r.Header.Get(dashauth.HeaderName)
		// The token is for this check alone: no handler below sees it.
		r.Header.Del(dashauth.HeaderName)
		if !callerMutates(r) {
			next.ServeHTTP(w, r)
			return
		}
		client, server := requestEnds(r)
		// An end that cannot be parsed is judged as local: the lookup then
		// reads it as unknown and the platform's row decides.
		local := !client.IsValid() || callerid.IsLocalPeer(client, server)
		f := dashauth.Facts{
			Mutating:       true,
			LocalPeer:      local,
			Platform:       platform,
			TokenRequired:  required,
			TokenPresented: presented != "",
			TokenValid:     dashauth.ValidToken(token) && dashauth.Equal(presented, token),
			Browser:        requestOrigin(r) != "",
		}
		if local {
			f.Peer = owner(r.Context(), client, server)
		}
		d := dashauth.Decide(f)
		if d.Verdict == dashauth.Allow {
			next.ServeHTTP(w, r)
			return
		}
		if s.ownerRefusals.first(r.URL.Path) {
			peer := "unknown"
			if f.Peer.Owner != dashauth.OwnerUnknown {
				peer = f.Peer.Account.String()
			}
			s.opts.Logger.Warn("dashboard: refused a write (logged once per path)",
				"method", r.Method, "path", r.URL.Path, "rule", d.Rule, "code", d.Code,
				"peer", peer, "cause", string(f.Peer.Cause), "detail", f.Peer.Detail)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(d.Status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": d.Reason, "code": d.Code})
	})
}
