//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// sandbox_sandhold_use_routes.go is the SandHold card's Use SandHold and Stop
// using SandHold buttons (and the New Terminal dialog's, on its SandHold row
// while that is off). Where it stands, with the exact list of changes, rides
// GET /api/terminal/sandbox/sandhold (the place view's "use"); the card shows
// that list before anything is changed, and the click sends its fingerprint:
//
//   - POST /api/terminal/sandbox/sandhold/use {"fingerprint"} makes the
//     changes (sandbox_sandhold_use.go).
//   - POST /api/terminal/sandbox/sandhold/use/undo {"fingerprint"} puts back
//     what Use SandHold changed.
//
// The connect routes' rules: owner-local (CapabilityLocal), the confirm
// token in the header with its cookie, a JSON body; Use SandHold is refused
// when an AI agent's process sent it (it turns on sandboxed launches on a
// remote node, the person's call; the guard denies it too,
// rules_selfapproval.go). Stop using SandHold is the person's call too: it
// turns sandboxed launches back off, which an agent must not do for itself
// (as with the disconnect and `observer sandbox setup undo`).

// sandholdUseRoutes are the card's Use SandHold routes.
func sandholdUseRoutes(configPath string, caller sandholdCaller) []dashapi.ExtraRoute {
	sec := dashapi.Section("terminals")
	return []dashapi.ExtraRoute{
		{Pattern: "POST /api/terminal/sandbox/sandhold/use", Capability: dashapi.CapabilityLocal, Section: sec, Handler: sandholdUseHandler(configPath, caller, false)},
		{Pattern: "POST /api/terminal/sandbox/sandhold/use/undo", Capability: dashapi.CapabilityLocal, Section: sec, Handler: sandholdUseHandler(configPath, caller, true)},
	}
}

// sandholdUseBody is the body of both routes.
type sandholdUseBody struct {
	Fingerprint string `json:"fingerprint"`
}

// sandholdUseRouteIO is the writer the routes use (a variable so tests
// replace the live apply).
var sandholdUseRouteIO = func(configPath string) sandholdUseIO {
	return sandholdUseIOFor(configPath, "dashboard")
}

func sandholdUseHandler(configPath string, caller sandholdCaller, undo bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !hostedConfirmed(w, r) || sandholdUseAgentRefused(w, r, caller, undo) {
			return
		}
		var b sandholdUseBody
		dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&b); err != nil && !errors.Is(err, io.EOF) {
			sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "the request body is not {\"fingerprint\": \"<the list shown>\"}"})
			return
		}
		b.Fingerprint = strings.TrimSpace(b.Fingerprint)
		if b.Fingerprint == "" {
			sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "the fingerprint of the list of changes shown is required", "fix": "reload the page and look at the list again"})
			return
		}
		c, err := config.Load(config.LoadOptions{GlobalPath: configPath})
		if err != nil {
			sandholdDashJSON(w, http.StatusInternalServerError, map[string]string{"error": "load config: " + sandhold.PlainLine(err.Error())})
			return
		}
		obs := sandholdObserverDir(c)
		run := sandholdUseApply
		if undo {
			run = sandholdUseUndo
		}
		v, changed, err := run(r.Context(), configPath, obs, b.Fingerprint, sandholdUseRouteIO(configPath))
		var se *sandboxSetupError
		switch {
		case err == nil:
			sandholdDashJSON(w, http.StatusOK, map[string]any{"use": v, "changed": changed})
		case errors.Is(err, errSandholdUseNothing):
			sandholdDashJSON(w, http.StatusConflict, map[string]any{"error": "There is nothing to change: " + sandholdUseNothingWhy(undo), "code": "nothing_to_change", "use": v})
		case errors.Is(err, errSandholdUseStale):
			sandholdDashJSON(w, http.StatusConflict, map[string]string{"error": "The settings changed since the list was shown.", "fix": "Look at the list again and press the button once more.", "code": "stale"})
		case errors.As(err, &se):
			sandholdDashJSON(w, se.status, map[string]string{"error": sandhold.PlainLine(se.msg), "code": se.code})
		default:
			sandholdDashJSON(w, http.StatusInternalServerError, map[string]string{"error": sandhold.PlainLine(err.Error())})
		}
	}
}

// sandholdUseNothingWhy says why there was nothing to change.
func sandholdUseNothingWhy(undo bool) string {
	if undo {
		return "every setting Use SandHold changed has been changed again since, so they are left as they are."
	}
	return "this machine already uses SandHold."
}

// sandholdUseAgentRefused refuses a Use SandHold, or a Stop using SandHold
// (undo), an AI agent's process sent.
func sandholdUseAgentRefused(w http.ResponseWriter, r *http.Request, caller sandholdCaller, undo bool) bool {
	if caller == nil {
		return false
	}
	client, server := sandholdRequestEnds(r)
	if who, _ := caller(r.Context(), client, server); who != dashapi.InitiatorAgent {
		return false
	}
	asked, button := "turn on SandHold for this machine's sandboxed terminals", "Use SandHold"
	if undo {
		asked, button = "stop using SandHold for this machine's sandboxed terminals", "Stop using SandHold"
	}
	sandholdDashJSON(w, http.StatusForbidden, map[string]string{
		"error": "An AI agent asked to " + asked + ". Only a person does that.",
		"fix":   "Press " + button + " on the SandHold card in Terminals > Settings > Sandboxes, or in New Terminal, yourself.",
		"code":  "agent_initiated",
	})
	return true
}
