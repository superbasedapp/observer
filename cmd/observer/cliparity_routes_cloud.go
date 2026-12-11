//go:build !sbo_omit_cloud_intelligence

package main

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_cloud.go: the T18.3 route of `observer cloud job <id>`
// (cliparity_routes.go), for Settings > Cloud Intelligence's job lookup. It
// runs cloudJobLookup, the verb's own function: the consent-gated read lane
// (cloudgateway.FeatureFetch), so a node with no live grant makes no
// request. A read; it changes nothing.

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, cloudCLITwinRoutes)
	dashboardWebParity["GET /api/cloud/jobs/{id}"] = webParity{Verb: "cloud job"}
}

func cloudCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	return []dashapi.ExtraRoute{
		env.route("GET /api/cloud/jobs/{id}", "cloud job", dashapi.Section("settings").WithSettings("cloud"), env.cloudJobHandler),
	}
}

// cloudJobView is `cloud job <id> --json`.
type cloudJobView struct {
	ID             string    `json:"id"`
	State          string    `json:"state"`
	TerminalReason string    `json:"terminal_reason,omitempty"`
	Feature        string    `json:"feature"`
	Attempts       int       `json:"attempts"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func (env cliTwinEnv) cloudJobHandler(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := cloudJobIDCheck(id); err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	st, ok := env.store(w)
	if !ok {
		return
	}
	cfg, err := env.config()
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, "load config: "+err.Error())
		return
	}
	status, err := cloudJobLookup(r.Context(), cfg, st, "", "", id)
	switch {
	case errors.Is(err, cloudgateway.ErrJobNotFound):
		cliTwinJSON(w, http.StatusNotFound, map[string]string{"error": "job not found for this device's account", "code": "job_not_found"})
		return
	case errors.Is(err, errCloudJobNoGrant):
		cliTwinJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "no_live_grant"})
		return
	case err != nil:
		cliTwinError(w, http.StatusBadGateway, err.Error())
		return
	}
	cliTwinOK(w, cloudJobView{
		ID: status.ID, State: status.State, TerminalReason: status.TerminalReason, Feature: status.Feature,
		Attempts: status.Attempts, CreatedAt: status.CreatedAt, UpdatedAt: status.UpdatedAt,
	})
}
