package main

import (
	"bytes"
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudsession"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_sandbox2_cloud.go: the T18.3 routes (cliparity_routes.go)
// of `observer cloud-session init` and `cloud-session remove`, for the Cloud
// agent setup card of Settings > Connected tools (beside the ship tokens).
// Both run the verb's own function (runCloudSessionInit,
// runCloudSessionRemove) on a repository the person names by its absolute
// path, and answer the verb's printed diff and notes. dry_run previews,
// writing nothing, as --dry-run does.
//
// The files init writes carry the sandbox gate and flush hooks a cloud
// agent runs under, and remove takes them out, so an AI agent's request is
// refused (personOnly): an agent would otherwise be writing, or removing,
// the gate that judges it.

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, cloudSessionCLITwinRoutes)
	dashboardWebParity["GET /api/cloud-session/repo/agents"] = webParity{Verb: "cloud-session init"}
	dashboardWebParity["POST /api/cloud-session/repo/init"] = webParity{Verb: "cloud-session init"}
	dashboardWebParity["POST /api/cloud-session/repo/remove"] = webParity{Verb: "cloud-session remove"}
}

func cloudSessionCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	sec := dashapi.Section("settings").WithSettings("cloud")
	return []dashapi.ExtraRoute{
		env.route("GET /api/cloud-session/repo/agents", "cloud-session init", sec, cloudSessionAgentsHandler),
		env.route("POST /api/cloud-session/repo/init", "cloud-session init", sec, env.personOnly("write a cloud agent's Observer setup into a repository", env.cloudSessionInitHandler)),
		env.route("POST /api/cloud-session/repo/remove", "cloud-session remove", sec, env.personOnly("remove a cloud agent's Observer setup from a repository", cloudSessionRemoveHandler)),
	}
}

// cloudSessionAgentsHandler lists the agents and choices init takes (the
// verb's flag help).
func cloudSessionAgentsHandler(w http.ResponseWriter, _ *http.Request) {
	cliTwinOK(w, map[string]any{
		"agents":          cloudsession.AgentIDs(),
		"destinations":    []string{string(cloudsession.DestOrg), string(cloudsession.DestNode)},
		"shares":          []string{string(cloudsession.ShareFullContent), string(cloudsession.ShareMetadataOnly)},
		"install_sources": []string{string(cloudsession.InstallNpm), string(cloudsession.InstallRelease)},
		"guard_modes":     cloudsession.GuardModes(),
	})
}

// cloudSessionInitBody is init's flags as the card sends them (the hand
// pins, registry and release mirrors and install dir stay CLI flags; their
// defaults apply).
type cloudSessionInitBody struct {
	Agent           string `json:"agent"`
	Repo            string `json:"repo"`
	Destination     string `json:"destination"`
	URL             string `json:"url"`
	Share           string `json:"share"`
	InstallSource   string `json:"install_source"`
	ObserverVersion string `json:"observer_version"`
	Every           int    `json:"every"`
	Guard           bool   `json:"guard"`
	GuardMode       string `json:"guard_mode"`
	MCP             bool   `json:"mcp"`
	CodeIntel       bool   `json:"codeintel"`
	OTelLoopback    bool   `json:"otel_loopback"`
	Reformat        bool   `json:"reformat"`
	DryRun          bool   `json:"dry_run"`
}

// cloudSessionRepoParam checks the repository the page names: an absolute
// path (the daemon's working directory means nothing to the person).
func cloudSessionRepoParam(w http.ResponseWriter, repo string) (string, bool) {
	repo = strings.TrimSpace(repo)
	if repo == "" || !filepath.IsAbs(repo) {
		cliTwinError(w, http.StatusBadRequest, "repo must be the repository's absolute path")
		return "", false
	}
	return filepath.Clean(repo), true
}

// cloudSessionInitTimeout bounds one init (the npm pin lookup and the
// guard policy fetch have their own, shorter bounds).
const cloudSessionInitTimeout = 3 * time.Minute

func (env cliTwinEnv) cloudSessionInitHandler(w http.ResponseWriter, r *http.Request) {
	body := cloudSessionInitBody{Destination: string(cloudsession.DestOrg), InstallSource: string(cloudsession.InstallNpm), GuardMode: string(cloudsession.GuardEnforce)}
	if !cliTwinWrite(w, r, &body) {
		return
	}
	repo, ok := cloudSessionRepoParam(w, body.Repo)
	if !ok {
		return
	}
	if strings.TrimSpace(body.Agent) == "" {
		cliTwinError(w, http.StatusBadRequest, "agent is required: "+agentFlagHelp())
		return
	}
	if body.Every < 0 {
		cliTwinError(w, http.StatusBadRequest, "every must be 0 (the default) or more")
		return
	}
	o := cloudSessionInitOptions{
		Agent: strings.TrimSpace(body.Agent), Repo: repo,
		Destination: strings.TrimSpace(body.Destination), URL: strings.TrimSpace(body.URL),
		Share: strings.TrimSpace(body.Share), InstallSource: strings.TrimSpace(body.InstallSource),
		ObserverVersion: strings.TrimSpace(body.ObserverVersion), Every: body.Every,
		Guard: body.Guard, GuardMode: strings.TrimSpace(body.GuardMode), ConfigPath: env.ConfigPath,
		MCP: body.MCP, CodeIntel: body.CodeIntel, OTelLoopback: body.OTelLoopback,
		Reformat: body.Reformat, DryRun: body.DryRun,
	}
	ctx, cancel := context.WithTimeout(r.Context(), cloudSessionInitTimeout)
	defer cancel()
	var out bytes.Buffer
	if err := runCloudSessionInit(ctx, &out, o); err != nil {
		cliTwinJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "output": out.String()})
		return
	}
	cliTwinOK(w, map[string]any{"repo": repo, "dry_run": body.DryRun, "output": out.String()})
}

// cloudSessionRemoveBody is `cloud-session remove --agent A --repo R
// [--dry-run]`.
type cloudSessionRemoveBody struct {
	Agent  string `json:"agent"`
	Repo   string `json:"repo"`
	DryRun bool   `json:"dry_run"`
}

func cloudSessionRemoveHandler(w http.ResponseWriter, r *http.Request) {
	var body cloudSessionRemoveBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	repo, ok := cloudSessionRepoParam(w, body.Repo)
	if !ok {
		return
	}
	if strings.TrimSpace(body.Agent) == "" {
		cliTwinError(w, http.StatusBadRequest, "agent is required: "+agentFlagHelp())
		return
	}
	var out bytes.Buffer
	if err := runCloudSessionRemove(&out, strings.TrimSpace(body.Agent), repo, body.DryRun); err != nil {
		cliTwinJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "output": out.String()})
		return
	}
	cliTwinOK(w, map[string]any{"repo": repo, "dry_run": body.DryRun, "output": out.String()})
}
