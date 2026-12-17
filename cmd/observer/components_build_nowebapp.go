//go:build sbo_omit_ui_webapp || sbo_omit_ui_dashboard

package main

import "github.com/marmutapp/superbased-observer/internal/components"

// components_build_nowebapp.go reports the web app compiled out (component
// ui.webapp, headless plan phase 2). A `-tags sbo_omit_ui_webapp` build links
// the dashboard's webapp_omit.go instead of webapp_on.go, so the webapp
// package and its embedded bundle leave the binary while the dashboard's
// JSON API stays. A build without the dashboard (sbo_omit_ui_dashboard) has
// no web app either, so it marks ui.webapp too. It lives in the main
// package, like components_build_noexportxlsx.go, so the mark holds whatever
// else the build compiles out.
func init() { components.MarkOmitted("ui.webapp") }

// webAppInBuild: this binary has no web app, so no advice names one of its
// pages (dashboard_hint.go). The dashboard's JSON API may still be served.
const webAppInBuild = false
