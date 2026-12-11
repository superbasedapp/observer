//go:build !sbo_omit_notify_email

package main

import (
	"errors"
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_evalobs_digest.go: the T18.3 route of `observer digest
// send` (cliparity_routes.go), for the Cost page. A preview (dry_run) composes
// the email and sends nothing; a real send keeps the verb's own refusal while
// [email] is off and goes only to the configured recipients ([digest].to, else
// [email].to): the body names none.

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, digestCLITwinRoutes)
	dashboardWebParity["POST /api/digest/send"] = webParity{Verb: "digest send"}
}

func digestCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	return []dashapi.ExtraRoute{
		env.route("POST /api/digest/send", "digest send", dashapi.Section("cost"), env.digestSendHandler),
	}
}

// digestSendBody is `digest send [--dry-run]`. DryRun defaults to true: a
// send must say so.
type digestSendBody struct {
	DryRun *bool `json:"dry_run,omitempty"`
}

func (env cliTwinEnv) digestSendHandler(w http.ResponseWriter, r *http.Request) {
	var body digestSendBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	dryRun := body.DryRun == nil || *body.DryRun
	ok, db, cfg := env.configAndDB(w)
	if !ok {
		return
	}
	res, err := digestSend(r.Context(), cfg, db, dryRun)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errDigestEmailOff) {
			status = http.StatusConflict
		}
		cliTwinError(w, status, err.Error())
		return
	}
	cliTwinOK(w, res)
}
