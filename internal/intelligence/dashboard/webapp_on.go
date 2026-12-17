//go:build !sbo_omit_ui_webapp

package dashboard

import (
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/intelligence/dashboard/webapp"
)

// webapp_on.go is the one file of this package that imports the embedded web
// app (component ui.webapp, headless plan phase 2). webapp_omit.go is its
// twin: a `-tags sbo_omit_ui_webapp` build links that file instead, so the
// webapp package and its embedded bundle leave the binary while the JSON API
// stays.

// webAppHandler serves the embedded web app (the SPA shell, its assets and
// the guide).
func webAppHandler() http.Handler { return webapp.Handler() }

// webAppIndexHTML is the embedded build's index.html, which the CSP hashes
// the inline theme script from (security_headers.go).
func webAppIndexHTML() []byte { return webapp.IndexHTML() }
