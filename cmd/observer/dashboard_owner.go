package main

import (
	"fmt"
	"log/slog"
	"runtime"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashauth"
	"github.com/marmutapp/superbased-observer/internal/fsatomic"
	"github.com/marmutapp/superbased-observer/internal/platform/crossmount"
)

// dashboard_owner.go is the daemon side of the dashboard's owner check
// (security ledger PSA-1): the platform the unknown-owner rule reads, the
// per-install client token the daemon holds while
// [dashboard].require_client_token is on, and the read-only copy the CLI's
// daemon-backed verbs send. The lookup itself is internal/peerproc.Owner,
// wired into dashapi.Options.PeerOwner in every build (the owner check is
// not a terminals feature: a dashboard without terminals still writes
// config, approvals and routes).

// dashboardPeerPlatform is where this daemon runs, for
// dashauth.UnknownRule.
func dashboardPeerPlatform() dashauth.Platform {
	return dashauth.Platform{GOOS: runtime.GOOS, WSL: runtime.GOOS == "linux" && crossmount.IsWSL()}
}

// daemonDashboardClientToken is the token the daemon holds: "" while
// [dashboard].require_client_token is off (the file is not read or
// created). With the switch on it reads the token file, creating it owner-
// only on first use. A file it cannot use is logged and leaves the token
// empty, which the owner check reads as "no presented token is valid", so
// every non-browser write is refused until the file is fixed (fail closed).
func daemonDashboardClientToken(dc config.DashboardConfig, logger *slog.Logger) string {
	if !dc.RequireClientToken {
		return ""
	}
	tok, err := dashboardClientToken(dc.ClientTokenFile, resolveLocalTokenFile)
	if err != nil {
		if logger == nil {
			logger = slog.Default()
		}
		logger.Error("dashboard: [dashboard].require_client_token is on but the client token file cannot be used; every write from a non-browser client is refused until it is fixed",
			"file", dc.ClientTokenFile, "err", err)
		return ""
	}
	return tok
}

// cliDashboardClientToken is the token a CLI verb sends to the daemon's
// dashboard: the file [dashboard].client_token_file names, read read-only
// whatever the switch says (the CLI cannot know the daemon's setting, and
// the daemon ignores a token while the switch is off). "" when the file is
// absent, unusable or not a token; it never creates the file.
func cliDashboardClientToken(dc config.DashboardConfig) string {
	tok, err := dashboardClientToken(dc.ClientTokenFile, readLocalTokenFile)
	if err != nil {
		return ""
	}
	return tok
}

// dashboardClientToken reads (or, with resolveLocalTokenFile, creates) the
// token file at path and refuses one another account can read, the proxy
// client token's rule (proxyTokenFileOwnerOnly). "" with no error when
// the file is absent (read only) or path is empty.
func dashboardClientToken(path string, read func(string) (string, error)) (string, error) {
	if path == "" {
		return "", nil
	}
	tok, err := read(path)
	if err != nil {
		return "", err
	}
	if tok == "" {
		return "", nil
	}
	if !dashauth.ValidToken(tok) {
		return "", fmt.Errorf("dashboard client token file %s does not hold a token (64 lowercase hex characters); delete it and restart the daemon to create one", path)
	}
	ok, err := fsatomic.IsOwnerOnly(path)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("dashboard client token file %s is readable by other accounts; delete it and restart the daemon to create an owner-only one", path)
	}
	return tok, nil
}
