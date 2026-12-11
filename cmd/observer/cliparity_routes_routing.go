//go:build !sbo_omit_proxy_routing

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_routing.go: the T18.3 route of `observer routing
// import-benchmark <file>` (cliparity_routes.go), for the Routing page's
// Policy tab. The verb reads a file the caller names; the page uploads the
// file's text instead (the browser reads it), and the route runs the verb's
// own routingBenchmarkCheck on it. Like the verb it is a dry run: it
// activates nothing (that stays [routing] benchmark_files in config.toml)
// and writes nothing, but it carries the confirm token like every POST here.

// routingBenchmarkMaxBytes caps an uploaded benchmark file.
const routingBenchmarkMaxBytes = 2 << 20

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, routingCLITwinRoutes)
	dashboardWebParity["POST /api/routing/benchmark/check"] = webParity{Verb: "routing import-benchmark"}
}

func routingCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	return []dashapi.ExtraRoute{
		env.route("POST /api/routing/benchmark/check", "routing import-benchmark", dashapi.Section("routing"), routingBenchmarkCheckHandler),
	}
}

// routingBenchmarkBody is the uploaded file: its name (shown back only) and
// its text.
type routingBenchmarkBody struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

func routingBenchmarkCheckHandler(w http.ResponseWriter, r *http.Request) {
	// cliTwinWrite caps a body at 64 KiB; a benchmark file may be larger, so
	// the token and type are checked on an empty body and the upload is read
	// here under its own cap.
	raw, err := io.ReadAll(io.LimitReader(r.Body, routingBenchmarkMaxBytes+4096))
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	if len(raw) > routingBenchmarkMaxBytes+1024 {
		cliTwinError(w, http.StatusRequestEntityTooLarge, "the benchmark file is larger than 2 MiB")
		return
	}
	var none struct{}
	r.Body = io.NopCloser(strings.NewReader(""))
	if !cliTwinWrite(w, r, &none) {
		return
	}
	var body routingBenchmarkBody
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		cliTwinError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if strings.TrimSpace(body.Content) == "" {
		cliTwinError(w, http.StatusBadRequest, "content is required (the benchmark file's text)")
		return
	}
	check, err := routingBenchmarkCheck([]byte(body.Content))
	if err != nil {
		cliTwinJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error(), "code": "invalid_benchmark"})
		return
	}
	cliTwinOK(w, map[string]any{
		"name": body.Name, "provenance": check.Provenance, "placements": check.Placements,
		"note": "Nothing is active yet. To use it, add the file to [routing] benchmark_files in config.toml; placements load at daemon start, and explicit [routing.tiers] overrides win.",
	})
}
