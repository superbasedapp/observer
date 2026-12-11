//go:build !sbo_omit_security && !sbo_omit_security_deps && !sbo_omit_security_scan_trivy && !sbo_omit_security_scan_image_trivy

package main

import (
	"context"
	"io"
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_security_trivy.go: the T18.3 route of `security scan
// trivy-db refresh` (cliparity_routes_security.go), for the Scanners card: a
// job polled through GET /api/security/cli-jobs. The refresh downloads only
// after the person's accept (POST /api/security/scanners/trivydb, R-165), so
// it is not guarded itself.

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, securityTrivyCLITwinRoutes)
	dashboardWebParity["POST /api/security/scanners/trivydb/refresh"] = webParity{Verb: "security scan trivy-db refresh"}
}

func securityTrivyCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	return []dashapi.ExtraRoute{
		env.route("POST /api/security/scanners/trivydb/refresh", "security scan trivy-db refresh", securitySection, env.trivyDBRefreshHandler),
	}
}

func (env cliTwinEnv) trivyDBRefreshHandler(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !cliTwinWrite(w, r, &body) {
		return
	}
	configPath := env.ConfigPath
	secTwinJobStart(w, "trivy-db-refresh", secJobDBTimeout, func(ctx context.Context, out io.Writer) error {
		e, err := openTrivyDBEnvAt(ctx, configPath)
		if err != nil {
			return err
		}
		defer e.cleanup()
		return runTrivyDBRefresh(ctx, out, e)
	})
}
