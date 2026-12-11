//go:build !sbo_omit_security && !sbo_omit_security_scan_opengrep

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_security_code.go: the T18.3 routes of the code rule pack
// verbs (cliparity_routes_security.go), for the Code rules card: `security
// code rules list`, `security code rules import DIR` and `security code
// refresh` (a job, polled through GET /api/security/cli-jobs). The import is
// guarded (R-165, a grant verb): /api/security/code/rules is a route-prefix
// row of rules_selfapproval.go, so its POST is the person's.

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, securityCodeCLITwinRoutes)
	for pattern, row := range map[string]webParity{
		"GET /api/security/code/rules":         {Verb: "security code rules list"},
		"POST /api/security/code/rules/import": {Verb: "security code rules import"},
		"POST /api/security/code/refresh":      {Verb: "security code refresh"},
	} {
		dashboardWebParity[pattern] = row
	}
}

// secJobCodeTimeout bounds a rule pack refresh (two small signed kinds).
const secJobCodeTimeout = 10 * time.Minute

func securityCodeCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	return []dashapi.ExtraRoute{
		env.route("GET /api/security/code/rules", "security code rules list", securitySection, env.codeRulesListHandler),
		env.route("POST /api/security/code/rules/import", "security code rules import", securitySection, env.codeRulesImportHandler),
		env.route("POST /api/security/code/refresh", "security code refresh", securitySection, env.codeRefreshHandler),
	}
}

// codeEnv opens the verbs' env over the daemon's database, answering 404
// while the code rules component is not selected (the verbs' refusal).
func (env cliTwinEnv) codeEnv(w http.ResponseWriter) (*codeEnv, bool) {
	e, err := codeEnvForDash(env.ConfigPath, env.DB)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	if e == nil {
		cliTwinJSON(w, http.StatusNotFound, map[string]string{"error": errCodeNotSelected.Error(), "code": "component_not_installed", "detail": opengrepComponent})
		return nil, false
	}
	return e, true
}

func (env cliTwinEnv) codeRulesListHandler(w http.ResponseWriter, _ *http.Request) {
	e, ok := env.codeEnv(w)
	if !ok {
		return
	}
	defer e.cleanup()
	cliTwinOK(w, codeRulesListing(e))
}

func (env cliTwinEnv) codeRulesImportHandler(w http.ResponseWriter, r *http.Request) {
	var body cliTwinDirBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	dir, ok := cliTwinAbsDir(w, body.Dir, "dir")
	if !ok {
		return
	}
	e, ok := env.codeEnv(w)
	if !ok {
		return
	}
	defer e.cleanup()
	res, err := codeRulesImport(e, dir)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errCodeRulesManaged) {
			status = http.StatusConflict
		}
		cliTwinError(w, status, err.Error())
		return
	}
	cliTwinOK(w, res)
}

func (env cliTwinEnv) codeRefreshHandler(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !cliTwinWrite(w, r, &body) {
		return
	}
	e, ok := env.codeEnv(w)
	if !ok {
		return
	}
	secTwinJobStart(w, "code-refresh", secJobCodeTimeout, func(ctx context.Context, out io.Writer) error {
		defer e.cleanup()
		return writeCodeRefresh(ctx, out, e)
	})
}
