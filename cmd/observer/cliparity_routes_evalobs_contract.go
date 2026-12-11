//go:build !sbo_omit_integration_mcp_server

package main

import (
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_evalobs_contract.go: the T18.3 route of `observer
// contract` (cliparity_routes.go): the published stability contract, the
// artifact `contract --json` prints, for Settings > MCP.

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, contractCLITwinRoutes)
	dashboardWebParity["GET /api/contract"] = webParity{Verb: "contract"}
}

func contractCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	return []dashapi.ExtraRoute{
		env.route("GET /api/contract", "contract", dashapi.Section("settings"), contractHandler),
	}
}

// contractHandler answers buildContractDoc, the verb's own artifact.
func contractHandler(w http.ResponseWriter, _ *http.Request) {
	cliTwinOK(w, buildContractDoc())
}
