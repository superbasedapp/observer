//go:build !sbo_omit_terminals_sandbox_oci && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_sandbox2_oci.go: the T18.3 routes (cliparity_routes.go) of
// `observer sandbox oci devcontainer accept|revoke`, `sandbox oci
// forget-engine` and `sandbox oci image pull|prune`, for the Container
// sandboxes tools of Terminals > Sandbox settings. Each runs the verb's own
// function (ociDevcontainerPrepare + setDevcontainerConsent,
// ociDevcontainerRevoke, ociForgetEngine, ociImagePull, ociImagePrune) with
// the daemon's config, so the driver-selected check and every refusal are
// the verb's.
//
// Accepting a repository's .devcontainer image is a trust decision: the
// page shows what the accept would allow first (GET, the verb's own
// listing), the accept names the image digest the person saw and is
// refused when the file changed since, and a request an AI agent's process
// sent is refused (personOnly), as the repository trust accept is.
//
// `image pull` can take minutes (the engine fetches the image): its POST
// starts one pull in the background and its GET reports the lines so far,
// one pull at a time.

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, ociCLITwinRoutes)
	dashboardWebParity["GET /api/terminal/sandbox/oci/devcontainer"] = webParity{Verb: "sandbox oci devcontainer accept"}
	dashboardWebParity["POST /api/terminal/sandbox/oci/devcontainer/accept"] = webParity{Verb: "sandbox oci devcontainer accept"}
	dashboardWebParity["POST /api/terminal/sandbox/oci/devcontainer/revoke"] = webParity{Verb: "sandbox oci devcontainer revoke"}
	dashboardWebParity["POST /api/terminal/sandbox/oci/forget-engine"] = webParity{Verb: "sandbox oci forget-engine"}
	dashboardWebParity["POST /api/terminal/sandbox/oci/image/pull"] = webParity{Verb: "sandbox oci image pull"}
	dashboardWebParity["GET /api/terminal/sandbox/oci/image/pull"] = webParity{Verb: "sandbox oci image pull"}
	dashboardWebParity["POST /api/terminal/sandbox/oci/image/prune"] = webParity{Verb: "sandbox oci image prune"}
}

func ociCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	sec := dashapi.Section("terminals")
	return []dashapi.ExtraRoute{
		env.route("GET /api/terminal/sandbox/oci/devcontainer", "sandbox oci devcontainer accept", sec, env.ociDevcontainerPreviewHandler),
		env.route("POST /api/terminal/sandbox/oci/devcontainer/accept", "sandbox oci devcontainer accept", sec, env.personOnly("accept a repository's .devcontainer image for container sandboxes", env.ociDevcontainerAcceptHandler)),
		env.route("POST /api/terminal/sandbox/oci/devcontainer/revoke", "sandbox oci devcontainer revoke", sec, env.ociDevcontainerRevokeHandler),
		env.route("POST /api/terminal/sandbox/oci/forget-engine", "sandbox oci forget-engine", sec, env.ociForgetEngineHandler),
		env.route("POST /api/terminal/sandbox/oci/image/pull", "sandbox oci image pull", sec, env.ociImagePullStartHandler),
		env.route("GET /api/terminal/sandbox/oci/image/pull", "sandbox oci image pull", sec, ociImagePullStateHandler),
		env.route("POST /api/terminal/sandbox/oci/image/prune", "sandbox oci image prune", sec, env.ociImagePruneHandler),
	}
}

// ociTwinTimeout bounds the engine calls of the quick routes.
const ociTwinTimeout = 5 * time.Minute

// ociRepoParam checks a repository named by the page: an absolute path
// (the daemon's working directory means nothing to the person).
func ociRepoParam(w http.ResponseWriter, repo string) (string, bool) {
	repo = strings.TrimSpace(repo)
	if repo == "" || !filepath.IsAbs(repo) {
		cliTwinError(w, http.StatusBadRequest, "repo must be the repository's absolute path")
		return "", false
	}
	return filepath.Clean(repo), true
}

// ociDevcontainerView is what `devcontainer accept` shows before it
// consents, and whether this digest is already accepted.
type ociDevcontainerView struct {
	Repo       string   `json:"repo"`
	Image      string   `json:"image"`
	Env        []string `json:"env"`
	DroppedEnv []string `json:"dropped_env"`
	Ignored    []string `json:"ignored"`
	Accepted   bool     `json:"accepted"`
	// AcceptedImage is the digest accepted for this repository ("" none).
	AcceptedImage string `json:"accepted_image"`
}

func (env cliTwinEnv) ociDevcontainerPreview(ctx context.Context, repo string) (ociDevcontainerView, error) {
	p, err := ociDevcontainerPrepare(ctx, env.ConfigPath, repo)
	if err != nil {
		return ociDevcontainerView{}, err
	}
	accepted := devcontainerConsents(p.observerDir)[p.repo]
	return ociDevcontainerView{
		Repo: p.repo, Image: p.dc.Image,
		Env: ociNonNil(p.dc.Env), DroppedEnv: ociNonNil(p.dc.DroppedEnv), Ignored: ociNonNil(p.dc.Ignored),
		Accepted: accepted == p.dc.Image, AcceptedImage: accepted,
	}, nil
}

func ociNonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (env cliTwinEnv) ociDevcontainerPreviewHandler(w http.ResponseWriter, r *http.Request) {
	repo, ok := ociRepoParam(w, r.URL.Query().Get("repo"))
	if !ok {
		return
	}
	v, err := env.ociDevcontainerPreview(r.Context(), repo)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	cliTwinOK(w, v)
}

// ociDevcontainerAcceptBody is `devcontainer accept --repo R`, with the
// image digest the person saw in the preview.
type ociDevcontainerAcceptBody struct {
	Repo  string `json:"repo"`
	Image string `json:"image"`
}

func (env cliTwinEnv) ociDevcontainerAcceptHandler(w http.ResponseWriter, r *http.Request) {
	var body ociDevcontainerAcceptBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	repo, ok := ociRepoParam(w, body.Repo)
	if !ok {
		return
	}
	if strings.TrimSpace(body.Image) == "" {
		cliTwinError(w, http.StatusBadRequest, "image is required: the digest shown in the preview")
		return
	}
	p, err := ociDevcontainerPrepare(r.Context(), env.ConfigPath, repo)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	if p.dc.Image != strings.TrimSpace(body.Image) {
		cliTwinJSON(w, http.StatusConflict, map[string]string{
			"error": "the repository's .devcontainer image changed since you looked; review it again",
			"code":  "image_changed",
		})
		return
	}
	if err := setDevcontainerConsent(p.observerDir, p.repo, p.dc.Image); err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{
		"repo": p.repo, "image": p.dc.Image, "accepted": true,
		"note": "Accepted for this repository and this digest only; a changed image asks again.",
	})
}

// ociDevcontainerRevokeBody is `devcontainer revoke --repo R`.
type ociDevcontainerRevokeBody struct {
	Repo string `json:"repo"`
}

func (env cliTwinEnv) ociDevcontainerRevokeHandler(w http.ResponseWriter, r *http.Request) {
	var body ociDevcontainerRevokeBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	repo, ok := ociRepoParam(w, body.Repo)
	if !ok {
		return
	}
	got, err := ociDevcontainerRevoke(r.Context(), env.ConfigPath, repo)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{"repo": got, "revoked": true})
}

// ociForgetEngineBody is `forget-engine [--socket S]`.
type ociForgetEngineBody struct {
	Socket string `json:"socket"`
}

func (env cliTwinEnv) ociForgetEngineHandler(w http.ResponseWriter, r *http.Request) {
	var body ociForgetEngineBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	socket := strings.TrimSpace(body.Socket)
	if socket != "" && (len(socket) > 1024 || strings.ContainsFunc(socket, func(r rune) bool { return r < 0x20 || r == 0x7f })) {
		cliTwinError(w, http.StatusBadRequest, "socket is too long or holds a control character")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), ociTwinTimeout)
	defer cancel()
	got, err := ociForgetEngine(ctx, env.ConfigPath, socket)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{
		"socket": got, "forgotten": true,
		"note": "the next probe records the daemon it finds there",
	})
}

func (env cliTwinEnv) ociImagePruneHandler(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !cliTwinWrite(w, r, &body) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), ociTwinTimeout)
	defer cancel()
	var lines []string
	err := ociImagePruneFn(ctx, env.ConfigPath, func(l string) { lines = append(lines, l) })
	out := map[string]any{"lines": ociNonNil(lines), "ok": err == nil}
	if err != nil {
		out["error"] = err.Error()
	}
	cliTwinOK(w, out)
}

// The pull and prune the routes run (test seams over the verbs' own
// functions).
var (
	ociImagePullFn  = ociImagePull
	ociImagePruneFn = ociImagePrune
)

// ociImagePullTimeout bounds one background pull.
const ociImagePullTimeout = 45 * time.Minute

// ociPullState is the one background pull: its lines so far and how it
// ended.
type ociPullState struct {
	State      string    `json:"state"` // "", running, done, failed
	Lines      []string  `json:"lines"`
	Error      string    `json:"error,omitempty"`
	StartedAt  time.Time `json:"started_at,omitzero"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
}

var ociPull = struct {
	mu sync.Mutex
	st ociPullState
}{}

func (env cliTwinEnv) ociImagePullStartHandler(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !cliTwinWrite(w, r, &body) {
		return
	}
	ociPull.mu.Lock()
	if ociPull.st.State == "running" {
		ociPull.mu.Unlock()
		cliTwinError(w, http.StatusConflict, "a pull is already running")
		return
	}
	ociPull.st = ociPullState{State: "running", Lines: []string{}, StartedAt: time.Now().UTC()}
	snap := ociPull.st
	ociPull.mu.Unlock()
	cfgPath, pull := env.ConfigPath, ociImagePullFn
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), ociImagePullTimeout)
		defer cancel()
		err := pull(ctx, cfgPath, func(l string) {
			ociPull.mu.Lock()
			ociPull.st.Lines = append(ociPull.st.Lines, l)
			ociPull.mu.Unlock()
		})
		ociPull.mu.Lock()
		defer ociPull.mu.Unlock()
		ociPull.st.FinishedAt = time.Now().UTC()
		if err != nil {
			ociPull.st.State, ociPull.st.Error = "failed", err.Error()
			return
		}
		ociPull.st.State = "done"
	}()
	cliTwinJSON(w, http.StatusAccepted, snap)
}

func ociImagePullStateHandler(w http.ResponseWriter, _ *http.Request) {
	ociPull.mu.Lock()
	st := ociPull.st
	st.Lines = append([]string{}, st.Lines...)
	ociPull.mu.Unlock()
	cliTwinOK(w, st)
}
