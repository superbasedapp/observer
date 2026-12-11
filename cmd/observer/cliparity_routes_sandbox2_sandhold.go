//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// cliparity_routes_sandbox2_sandhold.go: the T18.3 routes (cliparity_routes.go)
// of `observer sandbox whoami` and `sandbox key`, for the Account section of
// Terminals > Sandboxes. Each reaches the connected node over the connection
// this machine already has (sandholdNodeClient, as the SandHold card's other
// routes do) and does what its verb does: Whoami, and sandholdKeyCheck then
// sandholdMintKey.
//
// `sandbox secrets set|rm` have their dashboard forms in the Profiles
// section (PUT and DELETE /api/terminal/sandbox/sandhold/secrets/{name},
// sandbox_sandhold_profiles_routes.go), so they get no second route here.
//
// The key or token of the connection never reaches the browser
// (sandholdNodeJSON scrubs every answer of it). A minted SDK key is shown
// once, like the verb prints it once, and is not kept. Minting a key is a
// person's call: a request an AI agent's process sent is refused here
// (personOnly), as guard asks before an agent runs the verb.

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, sandholdCLITwinRoutes)
	dashboardWebParity["GET /api/terminal/sandbox/sandhold/whoami"] = webParity{Verb: "sandbox whoami"}
	dashboardWebParity["POST /api/terminal/sandbox/sandhold/key"] = webParity{Verb: "sandbox key"}
}

func sandholdCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	sec := dashapi.Section("terminals")
	return []dashapi.ExtraRoute{
		env.route("GET /api/terminal/sandbox/sandhold/whoami", "sandbox whoami", sec, sandholdWhoamiHandler(env.ConfigPath)),
		env.route("POST /api/terminal/sandbox/sandhold/key", "sandbox key", sec, env.personOnly("make a SandHold API key", sandholdKeyHandler(env.ConfigPath))),
	}
}

// sandholdTwinTimeout bounds one node call from these routes.
const sandholdTwinTimeout = 30 * time.Second

// sandholdWhoamiHandler is `observer sandbox whoami`: the identity the node
// sees for this machine. A GET that calls the node needs the confirm
// token's header (sandholdGetConfirmed).
func sandholdWhoamiHandler(configPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !sandholdGetConfirmed(w, r) {
			return
		}
		c, ok := sandholdNodeClient(w, configPath, false)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), sandholdTwinTimeout)
		defer cancel()
		who, err := c.api.Whoami(ctx)
		if err != nil {
			sandholdWriteNodeError(w, err, c.scrubSet(), c.viaOrg)
			return
		}
		sandholdNodeJSON(w, http.StatusOK, map[string]any{"node": c.api.URL, "whoami": who}, c.scrubSet())
	}
}

// sandholdKeyBody is `sandbox key --name N --ttl D` (ttl a Go duration,
// "" = the verb's default of 7 days).
type sandholdKeyBody struct {
	Name string `json:"name"`
	TTL  string `json:"ttl"`
}

// sandholdKeyDefaultTTL is the verb's --ttl default.
const sandholdKeyDefaultTTL = 7 * 24 * time.Hour

// sandholdKeyHandler is `observer sandbox key`: the verb's checks
// (sandholdKeyCheck: the organization's connection rule, the lifetime, the
// label), then the mint.
func sandholdKeyHandler(configPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body sandholdKeyBody
		if !cliTwinWrite(w, r, &body) {
			return
		}
		ttl := sandholdKeyDefaultTTL
		if raw := strings.TrimSpace(body.TTL); raw != "" {
			d, err := time.ParseDuration(raw)
			if err != nil {
				cliTwinError(w, http.StatusBadRequest, "ttl must be a duration such as 168h")
				return
			}
			ttl = d
		}
		cfg, gov, err := config.LoadGovernance(config.LoadOptions{GlobalPath: configPath})
		if err != nil {
			cliTwinError(w, http.StatusInternalServerError, "the config could not be read")
			return
		}
		// What the organization publishes for SandHold, as the verb reads it.
		pub := cliEffectiveSandboxConfig(r.Context(), cfg, gov.PinsInForce).SandHold.Published
		name, err := sandholdKeyCheck(pub, body.Name, ttl)
		if errors.Is(err, errSandholdOrgKeys) {
			cliTwinError(w, http.StatusConflict, err.Error())
			return
		}
		if err != nil {
			cliTwinError(w, http.StatusBadRequest, strings.NewReplacer("--ttl", "ttl", "--name", "the key's label").Replace(err.Error()))
			return
		}
		c, ok := sandholdNodeClient(w, configPath, false)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), sandholdTwinTimeout)
		defer cancel()
		got, err := sandholdMintKey(ctx, c.api, name, ttl)
		if err != nil {
			sandholdWriteNodeError(w, err, c.scrubSet(), c.viaOrg)
			return
		}
		// The new key is the answer (shown once); the connection's own key
		// or token is still scrubbed.
		sandholdNodeJSON(w, http.StatusOK, map[string]any{
			"node": c.api.URL, "id": sandhold.PlainLine(got.ID), "key": got.Key, "expires_at": got.ExpiresAt,
			"note": "store it now, it is not shown again",
		}, c.scrubSet())
	}
}
