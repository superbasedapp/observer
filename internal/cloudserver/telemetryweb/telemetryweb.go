package telemetryweb

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed me machines
var files embed.FS

// MePath is the "My telemetry" page a view token opens.
const MePath = "/me/telemetry/"

// MachinesPath is the "Linked machines" page.
const MachinesPath = "/machines/"

// pageCSP is the pages' policy: same origin only, no framing, no inline code.
const pageCSP = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"

// setPageHeaders sets the pages' own security headers, replacing the
// customer CSP the API's security-header wrapper set (the pages load no
// third-party script).
func setPageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", pageCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
}

// serveUnder serves dir's files at prefix (prefix ends in "/").
func serveUnder(dir, prefix string) http.Handler {
	sub, err := fs.Sub(files, dir)
	if err != nil {
		// The embed always holds dir; a missing one is a build defect.
		return http.NotFoundHandler()
	}
	h := http.StripPrefix(prefix, http.FileServer(http.FS(sub)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setPageHeaders(w)
		if r.URL.Path+"/" == prefix {
			http.Redirect(w, r, prefix, http.StatusMovedPermanently)
			return
		}
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// Me serves /me/telemetry/ (and redirects /me/telemetry to it).
func Me() http.Handler { return serveUnder("me", MePath) }

// Machines serves /machines/ (and redirects /machines to it).
func Machines() http.Handler { return serveUnder("machines", MachinesPath) }
