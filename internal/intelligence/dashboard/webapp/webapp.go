package webapp

import (
	"embed"
	"io"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed all:dist
var distFS embed.FS

// MountPath is the prefix under which the React dashboard is
// served. Phase 8 cutover (2026-05-16): collapsed from /v2/ to
// /. Vite is configured with the matching `base: "/"`.
const MountPath = "/"

// IndexHTML returns the raw bytes of the embedded build's index.html, or nil
// when it is absent (a broken embed). The dashboard's execute-tier CSP reads
// this to compute the SHA-256 hash of any INLINE <script> the Vite build emits
// (the theme pre-paint), so `script-src` can allow exactly those inline blocks
// without an 'unsafe-inline' fallback — and the hash stays in lock-step with the
// actual shipped HTML instead of drifting from a hard-coded constant.
func IndexHTML() []byte {
	b, err := distFS.ReadFile("dist/index.html")
	if err != nil {
		return nil
	}
	return b
}

// Handler returns an http.Handler that serves the embedded React
// app at root. Unknown paths fall back to index.html so React
// Router can render client-side routes.
//
// Asset requests under /assets/* (the fingerprinted Vite output)
// resolve via the FileServer; everything else is a client-side
// route and gets the SPA shell, except a path under /api/: no
// client-side route lives there, so a request that reaches this
// handler named a JSON route the dashboard did not mount (a module
// that is off, a route an older daemon lacks, a typo, or a method a
// method-split route does not serve) and answers 404 JSON instead of a
// 200 page a caller would parse as data (v1.49.2 N7, the org
// dashboard's SEC-H2 rule).
func Handler() http.Handler {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		// Static embed root is fixed; a failure here is a build-time bug.
		panic("webapp: dist/ embed sub failed: " + err.Error())
	}
	fileServer := http.FileServer(http.FS(sub))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAPIPath(r.URL.Path) {
			NotFoundJSON(w)
			return
		}
		clean := strings.TrimPrefix(r.URL.Path, "/")
		if clean == "" {
			serveIndex(w, r, sub)
			return
		}
		// The guide (T23): a plain page in a sub-directory of the build
		// (web/public/guide -> dist/guide). "/guide/" is its index.html;
		// fs paths cannot end in "/", so it is looked up explicitly.
		if strings.HasSuffix(clean, "/") && fs.ValidPath(clean+"index.html") {
			if f, err := sub.Open(clean + "index.html"); err == nil {
				_ = f.Close()
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		// Direct hit on an asset (incl. /assets/* fingerprinted bundles).
		if f, err := sub.Open(clean); err == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}
		// Anything else is a client-side route — fall back to index.html.
		serveIndex(w, r, sub)
	})
}

// IsAPIPath reports whether urlPath is the JSON API namespace (/api or a path
// under /api/). The match is exact-or-slash-prefixed, so a client-side route
// such as /apis or /apps is not caught by sharing a prefix.
func IsAPIPath(urlPath string) bool {
	return urlPath == "/api" || strings.HasPrefix(urlPath, "/api/")
}

// NotFoundJSON writes the dashboard's answer for an unmounted API path, in
// the shape every handler's own error uses ({"error": ...}), never cached.
func NotFoundJSON(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, `{"error":"not_found"}`+"\n")
}

func serveIndex(w http.ResponseWriter, _ *http.Request, sub fs.FS) {
	f, err := sub.Open("index.html")
	if err != nil {
		http.Error(w, "webapp: index.html missing", http.StatusInternalServerError)
		return
	}
	defer func() { _ = f.Close() }()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = io.Copy(w, f)
}
