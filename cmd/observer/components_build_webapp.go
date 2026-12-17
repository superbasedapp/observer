//go:build !sbo_omit_ui_webapp && !sbo_omit_ui_dashboard

package main

// webAppInBuild: this binary carries the node dashboard's web app (the
// pages), so advice may name a page as an alternative to the CLI step
// (dashboard_hint.go). Its counterpart is components_build_nowebapp.go.
const webAppInBuild = true
