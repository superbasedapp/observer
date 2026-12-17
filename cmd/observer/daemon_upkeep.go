package main

import (
	"context"
	"database/sql"
	"log/slog"
)

// daemon_upkeep.go holds the start-time upkeep every `observer start` daemon
// owes, whatever serves its dashboard: one with a dashboard, an attach-only
// one and a headless one (--no-dashboard, or a build without ui.dashboard)
// alike. Before headless phase 0
// (docs/plans/headless-node-and-online-dashboard-parity-2026-12-14.md,
// sections 6.1 and 8) these steps ran only inside the dashboard branch of
// start.go, so a headless daemon never settled a stale `applying` state,
// never published its update posture, never auto-applied an update, never
// recorded its first-run install kind and never folded split project rows.
// start.go calls each piece once, outside that branch.

// startDaemonRecords records, once per daemon start and before the watcher's
// first scan, whether this install is fresh (T-922) and folds the Windows
// project rows an older build split by case (WINNODE2 item 11). Both are
// fail-open; a nil handle records nothing.
func startDaemonRecords(ctx context.Context, database *sql.DB, dbPath string, logger *slog.Logger) {
	if database == nil {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	recordFirstRunInstall(ctx, database, dbPath, logger)
	mergeCaseDuplicateProjectsAtStart(ctx, database, logger)
}

// startDaemonUpdateRuntime runs the daemon side of enterprise update
// management (plan sections 3.7 and 3.9) on rt: it publishes the org-bound
// update posture, settles a state left `applying` with no parent watching (a
// kill after the old parent exited, or a host reboot), and starts the
// goroutine that reports the child self-check, when an older daemon spawned
// this one, and then runs the auto-apply loop. A nil rt ([update].enabled
// false, or a build without org.update) does nothing.
//
// listenAddr is what the child self-check waits for before it reports
// (updateSelfCheckAddr): a bind failure is exactly the boot crash the
// handshake exists to catch, so the report waits until that listener
// accepts, and the parent's own timeout bounds a listener that never comes
// up. An empty address reports at once.
func startDaemonUpdateRuntime(ctx context.Context, rt *updateRuntime, listenAddr string) {
	if rt == nil {
		return
	}
	// The org-bound posture is composed from this, and until it is set the
	// push envelope carries no update_posture key at all.
	rt.PublishPosture()
	// The residual ruling R14 recommends a supervisor for.
	rt.RecoverAtBoot(ctx)
	go func() {
		if handshakeChildNonce() != "" {
			waitForListener(ctx, listenAddr)
			rt.ReportChildSelfCheck(ctx)
		}
		rt.AutoApplyLoop(ctx)
	}()
}

// updateSelfCheckAddr picks the listener the update handshake's child
// self-check waits for: the dashboard's when this daemon serves one, else
// the proxy's when the proxy loop runs, else none. A headless daemon's
// proxy is the listener an apply hands over, so it is the one whose bind
// failure the parent must see.
func updateSelfCheckAddr(dashboard bool, dashboardAddr string, proxyRuns bool, proxyAddr string) string {
	switch {
	case dashboard:
		return dashboardAddr
	case proxyRuns:
		return proxyAddr
	default:
		return ""
	}
}
