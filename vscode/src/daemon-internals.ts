// Pure helpers for src/daemon.ts.
//
// Sized to the lockfile contract emitted by internal/diag/lockfile.go
// on the Go side: one observer-<pid>.lock per running daemon, under
// the DB directory (default ~/.observer/), JSON body
// {pid, started_at, db_path, binary_path}. Multiple locks coexist
// when the operator runs multiple daemons against different configs.

import * as path from 'node:path';
import * as os from 'node:os';
import * as fs from 'node:fs/promises';

export interface LockInfo {
  pid: number;
  started_at: string;
  db_path: string;
  binary_path: string;
  /**
   * no_dashboard: the daemon serves no local dashboard (started with
   * --no-dashboard, a build without one, or the dashboard component
   * off). Absent in a lock an older daemon wrote.
   */
  no_dashboard?: boolean;
  /**
   * no_web_app: the daemon serves its dashboard API but no web app (a
   * build without ui.webapp, or that component off; headless plan phase
   * 2). The extension's views keep working; only the panel changes.
   * Absent in a lock an older daemon wrote.
   */
  no_web_app?: boolean;
}

export type DaemonMode = 'detect' | 'managed' | 'auto';

/**
 * Resolve the observer DB directory. Honours OBSERVER_HOME env var
 * for the operator override; defaults to ~/.observer.
 */
export function dbDirDefault(env: NodeJS.ProcessEnv = process.env): string {
  if (env.OBSERVER_HOME && env.OBSERVER_HOME.length > 0) {
    return env.OBSERVER_HOME;
  }
  return path.join(env.HOME ?? env.USERPROFILE ?? os.homedir(), '.observer');
}

/**
 * Parse a single lockfile body. Returns undefined on malformed JSON,
 * missing fields, or non-integer pid. Type-narrowing is strict so
 * downstream code can rely on `LockInfo` shape without re-validating.
 */
export function parseLockInfo(raw: string): LockInfo | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return undefined;
  }
  if (!parsed || typeof parsed !== 'object') return undefined;
  const obj = parsed as Record<string, unknown>;
  const pid = obj.pid;
  if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 0) return undefined;
  const started_at = typeof obj.started_at === 'string' ? obj.started_at : '';
  const db_path = typeof obj.db_path === 'string' ? obj.db_path : '';
  const binary_path = typeof obj.binary_path === 'string' ? obj.binary_path : '';
  const info: LockInfo = { pid, started_at, db_path, binary_path };
  if (obj.no_dashboard === true) info.no_dashboard = true;
  if (obj.no_web_app === true) info.no_web_app = true;
  return info;
}

/**
 * readLiveDashboardListens counts the live dashboard listen records under
 * dbDir: the daemon's dashboard-listen.json and each standalone
 * `observer dashboard` process's dashboard-listen.<pid>.json
 * (cmd/observer/dashboard_listen_record.go). A record whose pid is not
 * running is ignored.
 */
export async function readLiveDashboardListens(
  dbDir: string,
  isAlive: (pid: number) => boolean = processAlive,
): Promise<number> {
  let entries: string[];
  try {
    entries = await fs.readdir(dbDir);
  } catch {
    return 0;
  }
  let live = 0;
  for (const name of entries) {
    if (!/^dashboard-listen(\.\d+)?\.json$/.test(name)) continue;
    let raw: string;
    try {
      raw = await fs.readFile(path.join(dbDir, name), 'utf8');
    } catch {
      continue;
    }
    let rec: unknown;
    try {
      rec = JSON.parse(raw);
    } catch {
      continue;
    }
    if (!rec || typeof rec !== 'object') continue;
    const r = rec as Record<string, unknown>;
    if (typeof r.addr !== 'string' || r.addr === '') continue;
    if (typeof r.pid !== 'number' || !Number.isInteger(r.pid) || !isAlive(r.pid)) continue;
    live++;
  }
  return live;
}

/**
 * attachedLock is the lock this extension attaches to: the first live
 * one, with no_dashboard cleared when some live process still serves a
 * dashboard beside it (a standalone `observer dashboard` next to a
 * headless daemon).
 */
export function attachedLock(lock: LockInfo, liveDashboardListens: number): LockInfo {
  if (!lock.no_dashboard || liveDashboardListens === 0) return lock;
  const { no_dashboard: _ignored, ...rest } = lock;
  return rest;
}

/** The daemon facts dashboardServed reads (a DaemonState fits). */
export interface DashboardFacts {
  readonly status: 'idle' | 'attached' | 'managed';
  readonly lock?: LockInfo;
}

/**
 * dashboardServed is the one test every panel, view, status bar and
 * poll asks before it talks to the daemon's dashboard port: a daemon
 * runs and its lock does not say it serves no dashboard.
 */
export function dashboardServed(s: DashboardFacts): boolean {
  return s.status !== 'idle' && !s.lock?.no_dashboard;
}

/**
 * headlessDaemon: a daemon runs but serves no dashboard (headless plan
 * phase 0). Surfaces show NO_DASHBOARD_* instead of "not running".
 */
export function headlessDaemon(s: DashboardFacts): boolean {
  return s.status !== 'idle' && !!s.lock?.no_dashboard;
}

/**
 * DashboardGate is what a surface does before it polls: 'idle' (no
 * daemon: offer a start), 'no-dashboard' (a daemon that serves none: say
 * so, poll nothing) or 'served' (poll).
 */
export type DashboardGate = 'idle' | 'no-dashboard' | 'served';

/** dashboardGate classifies a daemon state for the surfaces that poll it. */
export function dashboardGate(s: DashboardFacts): DashboardGate {
  if (s.status === 'idle') return 'idle';
  return s.lock?.no_dashboard ? 'no-dashboard' : 'served';
}

/** The short label a view or status bar shows for a headless daemon. */
export const NO_DASHBOARD_LABEL = 'Daemon serves no dashboard';

/** The longer explanation, for tooltips, the panel and the Output channel. */
export function noDashboardDetail(lock?: LockInfo): string {
  const who = lock ? `The running SuperBased daemon (PID ${lock.pid})` : 'The running SuperBased daemon';
  return `${who} serves no dashboard: it was started with --no-dashboard, its build has no dashboard, or the dashboard component is off. Capture and the proxy keep running; the dashboard panel, the sidebar views and the status bar stay off. Use the observer CLI, or restart the daemon with its dashboard (observer start).`;
}

/**
 * noWebApp: a daemon serves its dashboard API but no web app (headless
 * plan phase 2). The sidebar views, the status bar and every API call
 * keep working; the dashboard panel shows a card with the matching CLI
 * command instead of framing a page that is not there.
 */
export function noWebApp(s: DashboardFacts): boolean {
  return dashboardServed(s) && !!s.lock?.no_web_app;
}

/** The short label the panel shows for a daemon without a web app. */
export const NO_WEB_APP_LABEL = 'No web app in this Observer';

/** The longer explanation, for the panel. */
export function noWebAppDetail(lock?: LockInfo): string {
  const who = lock ? `The running SuperBased daemon (PID ${lock.pid})` : 'The running SuperBased daemon';
  return `${who} serves no web app: its build leaves the web app out, or the ui.webapp component is off. Its API, the CLI, the MCP server and this extension's views keep working. Use the command below, or your organization's online dashboard.`;
}

/**
 * Glob observer-*.lock under dbDir, parse each, drop entries whose
 * PIDs are not currently running. Sorted ascending by PID for
 * deterministic output (matches the Go-side `LiveLocks`).
 */
export async function readLiveLocks(
  dbDir: string,
  isAlive: (pid: number) => boolean = processAlive,
): Promise<LockInfo[]> {
  let entries: string[];
  try {
    entries = await fs.readdir(dbDir);
  } catch {
    return [];
  }
  const live: LockInfo[] = [];
  for (const name of entries) {
    if (!/^observer-\d+\.lock$/.test(name)) continue;
    let raw: string;
    try {
      raw = await fs.readFile(path.join(dbDir, name), 'utf8');
    } catch {
      continue;
    }
    const info = parseLockInfo(raw);
    if (!info) continue;
    if (!isAlive(info.pid)) continue;
    live.push(info);
  }
  live.sort((a, b) => a.pid - b.pid);
  return live;
}

/**
 * processAlive: POSIX uses kill(pid, 0) which throws ESRCH on dead
 * PIDs; Windows just relies on the kill(0) round-trip too — Node's
 * implementation maps it to OpenProcess + a no-op signal.
 *
 * Permission-denied (EPERM) means the process exists but we can't
 * signal it; for our purposes that's still "alive".
 */
export function processAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return code === 'EPERM';
  }
}

export type ModeDecision =
  | { action: 'attach'; lock: LockInfo }
  | { action: 'spawn' }
  | { action: 'idle'; reason: string };

/**
 * decideMode applies the three-mode contract from
 * docs/vscode-extension-tracker.md M1:
 *
 * - detect: attach if a live lock exists, otherwise idle. Never spawn.
 * - managed: spawn if no live lock; otherwise attach (the safety rail
 *   that prevents two daemons fighting over the same DB).
 * - auto: identical to managed.
 *
 * Centralising the decision here keeps daemon.ts thin and lets the
 * unit suite exercise the rail exhaustively.
 */
export function decideMode(mode: DaemonMode, live: LockInfo[]): ModeDecision {
  if (live.length > 0) {
    return { action: 'attach', lock: live[0] };
  }
  if (mode === 'detect') {
    return { action: 'idle', reason: 'no daemon running and observer.daemon.mode is "detect"' };
  }
  return { action: 'spawn' };
}

/** The daemon's usage telemetry kill switch (internal/config KillSwitchEnv). */
export const TELEMETRY_KILL_SWITCH_ENV = 'OBSERVER_TELEMETRY';

/**
 * daemonSpawnEnv is the environment for a daemon this extension starts
 * (TEL-S2). When VS Code's telemetry setting (`telemetry.telemetryLevel`,
 * read as `vscode.env.isTelemetryEnabled`) is off, the daemon starts with
 * OBSERVER_TELEMETRY=off, so it sends no usage telemetry. When it is on, the
 * inherited environment is kept as it is: a person's own OBSERVER_TELEMETRY
 * stays in force, and the daemon follows its own consent. A daemon this
 * extension did not start keeps its own environment.
 */
export function daemonSpawnEnv(base: NodeJS.ProcessEnv, vscodeTelemetryEnabled: boolean): NodeJS.ProcessEnv {
  const env = { ...base };
  if (!vscodeTelemetryEnabled) env[TELEMETRY_KILL_SWITCH_ENV] = 'off';
  return env;
}

/**
 * successorLock picks the daemon that took over from one that exited: a
 * live lock with another pid that serves the same database (when the
 * exited daemon's database is known). A daemon restarts itself on native
 * Windows by starting a new copy and exiting once the copy is ready
 * (L-495), so the extension's own child exits while a daemon still runs;
 * the extension attaches to that one instead of treating the exit as a
 * crash and starting a second daemon.
 */
export function successorLock(live: LockInfo[], exited: LockInfo | undefined): LockInfo | undefined {
  const pid = exited?.pid;
  const db = exited?.db_path ?? '';
  return live.find((l) => l.pid !== pid && (db === '' || l.db_path === db));
}

/** RESTART_COMMAND is the one restart command, however the daemon was started. */
export const RESTART_COMMAND = 'observer restart';

/** RESTART_CONFIRM_DETAIL is the confirmation's text for the Restart command. */
export const RESTART_CONFIRM_DETAIL =
  "Observer's proxy, watcher and dashboard start again, usually within a few seconds. " +
  'AI sessions routed through the proxy stay connected where the daemon can hand its proxy port to the new process; ' +
  `the Output channel shows what happened. This runs ${RESTART_COMMAND}.`;

/** RestartOutcome is what the Restart command tells the user when `observer restart` ends. */
export interface RestartOutcome {
  ok: boolean;
  message: string;
}

/**
 * restartOutcome reads how `observer restart` ended: exit 0 is done;
 * anything else is reported with the command's last line of output (its
 * refusal or error names the reason and the next step).
 */
export function restartOutcome(code: number | null, output: string): RestartOutcome {
  if (code === 0) return { ok: true, message: 'SuperBased: Observer restarted.' };
  const last = output
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== '')
    .pop();
  const why = last ? `: ${last}` : '';
  return {
    ok: false,
    message: `SuperBased: the restart did not finish${code === null ? '' : ` (exit ${code})`}${why}`,
  };
}
