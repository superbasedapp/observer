//go:build !sbo_omit_security && !sbo_omit_security_trust

package main

import (
	"errors"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_trust.go: the T18.3 route of `security trust revoke`
// (cliparity_routes.go), for the trust chip's review panel beside the
// accepted commands GET /api/security/trust lists. Revoking makes a launch
// ask again (it lowers nothing), so, like the verb, it is not guarded.

func init() { cliTwinRouteFuncs = append(cliTwinRouteFuncs, trustCLITwinRoutes) }

func trustCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	return []dashapi.ExtraRoute{
		env.route("POST /api/security/trust/revoke", "security trust revoke", dashapi.Section("code-security"), env.trustRevokeHandler),
	}
}

// trustRevokeBody is `security trust revoke <digest> --dir <dir>`.
type trustRevokeBody struct {
	Dir    string `json:"dir"`
	Digest string `json:"digest"`
}

func (env cliTwinEnv) trustRevokeHandler(w http.ResponseWriter, r *http.Request) {
	var body trustRevokeBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	dir, digest := strings.TrimSpace(body.Dir), strings.TrimSpace(body.Digest)
	if dir == "" || !filepath.IsAbs(dir) {
		cliTwinError(w, http.StatusBadRequest, "dir must be an absolute path to a directory")
		return
	}
	if digest == "" {
		cliTwinError(w, http.StatusBadRequest, "digest is required")
		return
	}
	root, err := securityTrustRevoke(r.Context(), env.ConfigPath, dir, digest)
	if err != nil {
		var none *noTrustAcceptError
		status := http.StatusBadRequest
		if errors.As(err, &none) {
			status = http.StatusNotFound
		}
		cliTwinError(w, status, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{"root": root, "digest": digest, "revoked": true})
}
