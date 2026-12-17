//go:build sbo_omit_ui_webapp

package dashboard

import "net/http"

// webapp_omit.go is the off side of webapp_on.go: in a `-tags
// sbo_omit_ui_webapp` build (component ui.webapp compiled out, headless plan
// phase 2) this package does not import the webapp package, so the embedded
// bundle is not in the binary. Every JSON route stays; the root handler
// (webapp_root.go) answers a browser with the no-web-app page.

// webAppHandler is nil: there is no web app to serve. rootHandler reads a
// nil handler as "not in this build".
func webAppHandler() http.Handler { return nil }

// webAppIndexHTML is nil: with no index.html there is no inline script to
// hash, and the CSP stays script-src 'self' (buildCSP's broken-embed case).
func webAppIndexHTML() []byte { return nil }
