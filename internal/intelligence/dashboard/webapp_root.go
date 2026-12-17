package dashboard

import (
	"context"
	"io"
	"net/http"
	"strings"
)

// webapp_root.go is what the dashboard mounts at "/" (headless plan phase 2,
// component ui.webapp). Every JSON route is registered on its own pattern, so
// only three things reach the root:
//
//   - a path under /api/ that no route mounted: 404 {"error":"not_found"},
//     whatever the web app's state (v1.49.2 N7);
//   - a browser request while the web app is in the build and active: the
//     embedded app (webAppHandler, webapp_on.go);
//   - a browser request while it is not: the plain no-web-app page below. A
//     build without it (-tags sbo_omit_ui_webapp) always serves the page; a
//     build with it serves the page while ui.webapp is inactive in the
//     component selection (L3), and the app again once it is active, with
//     no restart.
//
// The page names the CLI and the online dashboard. It has no script and no
// inline style, so the dashboard's CSP holds for it unchanged.

// webAppComponent is the catalog id of the embedded web app.
const webAppComponent = "ui.webapp"

// rootMountPath is the dashboard's root pattern: the web app (Vite base "/")
// or the no-web-app page. It equals webapp.MountPath, which only
// webapp_on.go may name.
const rootMountPath = "/"

// webAppHeader marks the no-web-app page, so a client (a script or a probe)
// can tell it from the app without parsing HTML. The VS Code extension reads
// the start lock's no_web_app instead.
const webAppHeader = "X-Observer-Web-App"

// rootHandler builds the dashboard's "/" handler.
func (s *Server) rootHandler() http.Handler {
	app := webAppHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isAPIPath(r.URL.Path) {
			writeAPINotFound(w)
			return
		}
		if why := s.noWebAppReason(r.Context(), app != nil); why != "" {
			writeNoWebAppPage(w, why)
			return
		}
		app.ServeHTTP(w, r)
	})
}

// noWebAppReason says why the root serves the no-web-app page, "" when it
// serves the app: the build has no web app, or the selection turned it off.
func (s *Server) noWebAppReason(ctx context.Context, inBuild bool) string {
	if !inBuild {
		return "this build does not include it (the ui.webapp component is compiled out)."
	}
	if s.opts.Components == nil {
		return ""
	}
	if snap, ok := s.comps.live(ctx); ok && !snap.Active(webAppComponent) {
		return "it is off in this machine's component selection. Turn it on with <code>observer components add ui.webapp</code>."
	}
	return ""
}

// isAPIPath reports whether urlPath is the JSON API namespace (/api or a path
// under /api/), matched exactly or on a slash so /apis and /apps are not
// caught. webapp.IsAPIPath keeps the same rule for the app's own handler; the
// dashboard applies it here so it holds in a build without the web app.
func isAPIPath(urlPath string) bool {
	return urlPath == "/api" || strings.HasPrefix(urlPath, "/api/")
}

// writeAPINotFound is the answer for an unmounted API path: the shape every
// handler's own error uses, never cached.
func writeAPINotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, `{"error":"not_found"}`+"\n")
}

// writeNoWebAppPage writes the plain page a browser gets when no web app is
// served. why is fixed text from noWebAppReason (no request data), so it
// needs no escaping.
func writeNoWebAppPage(w http.ResponseWriter, why string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set(webAppHeader, "absent")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, noWebAppPageHead+why+noWebAppPageTail)
}

const noWebAppPageHead = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SuperBased Observer: no web app</title>
</head>
<body>
<h1>No web app here</h1>
<p>This Observer serves no web app: `

const noWebAppPageTail = `</p>
<p>The daemon still runs. Its local API, the observer CLI, the MCP server for your AI agent and the VS Code extension's views keep working.</p>
<p>Use the CLI: <code>observer status</code>, <code>observer doctor</code>, or <code>observer --help</code> for every command. Your AI agent can also ask Observer through its MCP server.</p>
<p>For a screen, use your organization's online dashboard. <code>observer org status</code> shows its address when this machine is enrolled.</p>
</body>
</html>
`
