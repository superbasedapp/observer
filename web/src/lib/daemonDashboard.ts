// The sentence every "this dashboard cannot do that" refusal ends with: it
// names the dashboard to open, never a command (v1.49.2). The Go twin is
// openDaemonDashboard in internal/intelligence/dashboard/unavailable_words.go;
// daemonDashboard.test.ts keeps the two equal.
export const OPEN_DAEMON_DASHBOARD = "Open the dashboard the Observer daemon serves.";

/** What a dashboard without the file watcher says it does not do. */
export const NO_CAPTURE_HERE = `No history is captured here. ${OPEN_DAEMON_DASHBOARD}`;
