// Daemon lifecycle manager.
//
// Wraps the existing `observer start` binary: never re-implements
// its logic. Mode gating + lockfile safety rails come from
// daemon-internals.ts. This module is the "lifecycle owner" that
// holds the ChildProcess handle and the active LockInfo (when
// attached or managed) plus the vscode notification surface.

import * as vscode from 'vscode';
import { spawn, ChildProcess } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { ResolvedBinary } from './binary';
import { Client, withBackoff } from './api/client';
import { planNextRestart } from './crashRecovery';
import {
  DaemonMode,
  LockInfo,
  ModeDecision,
  attachedLock,
  daemonSpawnEnv,
  dashboardServed,
  dbDirDefault,
  decideMode,
  noDashboardDetail,
  processAlive,
  readLiveDashboardListens,
  readLiveLocks,
  RESTART_CONFIRM_DETAIL,
  restartOutcome,
  successorLock,
} from './daemon-internals';
import { EditorTokenSource } from './loc/tracker-internals';
import { output } from './output';

/**
 * DASHBOARD_TOKEN_FILENAME is the daemon's default
 * [dashboard].client_token_file basename, resolved inside the observer home
 * (OBSERVER_HOME, else ~/.observer), the loc editor token's rule: the
 * extension does not parse config.toml (security ledger PSA-1).
 */
const DASHBOARD_TOKEN_FILENAME = 'dashboard-client-token';

/**
 * dashboardTokenSource reads the dashboard client token from the daemon's
 * token file when it exists. The file is absent unless the operator turned
 * on [dashboard].require_client_token, so a miss is the normal case and is
 * re-checked at most once a minute (the daemon may start after VS Code).
 */
function dashboardTokenSource(): EditorTokenSource {
  return new EditorTokenSource({
    setting: () => '',
    tokenFile: () => path.join(dbDirDefault(), DASHBOARD_TOKEN_FILENAME),
    readFile: (p) => {
      try {
        return fs.readFileSync(p, 'utf8');
      } catch {
        return undefined;
      }
    },
  });
}

export interface DaemonState {
  readonly mode: DaemonMode;
  readonly status: 'idle' | 'attached' | 'managed';
  readonly lock?: LockInfo;
  readonly dashboardPort: number;
  readonly proxyPort: number;
}

export interface DaemonManagerOptions {
  binary: ResolvedBinary;
  dashboardPort: number;
  proxyPort: number;
  mode: DaemonMode;
}

const SIGTERM_GRACE_MS = 5_000;

export class DaemonManager implements vscode.Disposable {
  private state: DaemonState;
  private child: ChildProcess | undefined;
  private readonly client: Client;
  private readonly binary: ResolvedBinary;
  private readonly _onDidChangeState = new vscode.EventEmitter<DaemonState>();
  readonly onDidChangeState = this._onDidChangeState.event;
  /**
   * Set on the entry to stop(); cleared on a successful start. Tells
   * the exit handler whether the child died by our hand (don't
   * recover) or unexpectedly (recover via backoff).
   */
  private isStopping = false;
  /** Restart attempt count since the last successful health probe. */
  private restartAttempt = 0;
  private recoveryTimer: NodeJS.Timeout | undefined;

  constructor(opts: DaemonManagerOptions) {
    this.binary = opts.binary;
    this.state = {
      mode: opts.mode,
      status: 'idle',
      dashboardPort: opts.dashboardPort,
      proxyPort: opts.proxyPort,
    };
    // Every request to the dashboard port asks first whether a dashboard
    // is served there (headless plan phase 0): a daemon started without
    // one gets no polls at a port nothing of ours listens on.
    this.client = new Client({
      dashboardPort: opts.dashboardPort,
      dashboardServed: () => this.servesDashboard(),
      dashboardToken: dashboardTokenSource(),
    });
  }

  /**
   * servesDashboard: a daemon runs and its lock does not say it serves
   * no dashboard. Every panel, view and poll asks this (via
   * dashboardServed) before it talks to the dashboard port.
   */
  servesDashboard(): boolean {
    return dashboardServed(this.state);
  }

  /** liveLocks reads the live locks, each marked per the live dashboard listens beside it. */
  private async liveLocks(): Promise<LockInfo[]> {
    const dir = dbDirDefault();
    const live = await readLiveLocks(dir);
    if (!live.some((l) => l.no_dashboard)) return live;
    const listens = await readLiveDashboardListens(dir);
    return live.map((l) => attachedLock(l, listens));
  }

  getState(): DaemonState {
    return this.state;
  }

  getClient(): Client {
    return this.client;
  }

  /**
   * Apply the activation-time decision: attach if a live lock is
   * found, spawn if mode allows, idle otherwise. Safe to call
   * repeatedly — re-evaluates fresh state each time.
   */
  async reconcile(): Promise<DaemonState> {
    const live = await this.liveLocks();
    const decision = decideMode(this.state.mode, live);
    await this.apply(decision);
    return this.state;
  }

  private async apply(decision: ModeDecision): Promise<void> {
    switch (decision.action) {
      case 'attach':
        output.appendLine(
          `Attaching to existing daemon PID ${decision.lock.pid} (db_path=${decision.lock.db_path})`,
        );
        if (decision.lock.no_dashboard) output.appendLine(noDashboardDetail(decision.lock));
        this.setState({ status: 'attached', lock: decision.lock });
        return;
      case 'spawn':
        await this.spawnDaemon();
        return;
      case 'idle':
        output.appendLine(`Daemon idle: ${decision.reason}`);
        this.setState({ status: 'idle', lock: undefined });
        return;
    }
  }

  /**
   * Explicit start. Used by the observer.start command. Honours the
   * same safety rail as reconcile().
   */
  async start(): Promise<DaemonState> {
    if (this.state.mode === 'detect') {
      void vscode.window.showInformationMessage(
        'SuperBased: daemon.mode is "detect" - set it to "managed" or "auto" to allow the extension to spawn the daemon.',
      );
      return this.state;
    }
    const live = await this.liveLocks();
    if (live.length > 0) {
      void vscode.window.showInformationMessage(
        live[0].no_dashboard
          ? `SuperBased: already running (PID ${live[0].pid}) without a dashboard - attaching; the dashboard and the sidebar stay off.`
          : `SuperBased: already running (PID ${live[0].pid}) - attaching instead.`,
      );
      this.setState({ status: 'attached', lock: live[0] });
      return this.state;
    }
    await this.spawnDaemon();
    return this.state;
  }

  /**
   * Explicit stop. Only kills daemons WE spawned (status === managed).
   * Attached daemons are owned by whoever started them — we never
   * touch their process.
   */
  async stop(): Promise<DaemonState> {
    if (this.state.status !== 'managed' || !this.child) {
      void vscode.window.showInformationMessage(
        'SuperBased: no extension-managed daemon to stop.',
      );
      return this.state;
    }
    this.isStopping = true;
    this.cancelPendingRecovery();
    const pid = this.child.pid;
    output.appendLine(`Stopping managed daemon PID ${pid}`);
    try {
      this.child.kill('SIGTERM');
    } catch (err) {
      output.appendLine(`SIGTERM failed: ${(err as Error).message}`);
    }
    await new Promise((r) => setTimeout(r, SIGTERM_GRACE_MS));
    if (pid && processAlive(pid)) {
      output.appendLine(`PID ${pid} still alive after ${SIGTERM_GRACE_MS}ms - sending SIGKILL`);
      try {
        this.child.kill('SIGKILL');
      } catch (err) {
        output.appendLine(`SIGKILL failed: ${(err as Error).message}`);
      }
    }
    this.child = undefined;
    this.setState({ status: 'idle', lock: undefined });
    this.isStopping = false;
    return this.state;
  }

  private async spawnDaemon(): Promise<void> {
    const args = [
      'start',
      '--dashboard-addr',
      `127.0.0.1:${this.state.dashboardPort}`,
      '--port',
      String(this.state.proxyPort),
    ];
    output.appendLine(`Spawning ${this.binary.path} ${args.join(' ')}`);
    // VS Code's telemetry setting reaches the daemon it starts (TEL-S2): off
    // there starts it with OBSERVER_TELEMETRY=off. A change applies the next
    // time this extension starts the daemon.
    const telemetryEnabled = vscode.env.isTelemetryEnabled;
    if (!telemetryEnabled) {
      output.appendLine('VS Code telemetry is off: starting the daemon with OBSERVER_TELEMETRY=off');
    }
    const child = spawn(this.binary.path, args, {
      detached: false,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: daemonSpawnEnv(process.env, telemetryEnabled),
    });
    child.stdout?.on('data', (buf: Buffer) => {
      output.appendLine(`[daemon] ${buf.toString('utf8').trimEnd()}`);
    });
    child.stderr?.on('data', (buf: Buffer) => {
      output.appendLine(`[daemon!] ${buf.toString('utf8').trimEnd()}`);
    });
    // A failed spawn must ABORT the readiness wait below. Without this the
    // 'error' handler would mark the daemon idle but spawnDaemon would still
    // grind through the full withBackoff retry schedule and then fire a second,
    // misleading "dashboard did not respond" toast on top of the accurate
    // spawn-error toast. We race the health probe against spawnFailure (which
    // the error handler rejects) and suppress the health-probe toast when
    // spawnErrored is set.
    let spawnErrored = false;
    let rejectSpawn: (err: Error) => void = () => {};
    const spawnFailure = new Promise<never>((_, reject) => {
      rejectSpawn = reject;
    });
    // The health probe usually wins the race, leaving spawnFailure unsettled —
    // attach a no-op catch so that never surfaces as an unhandled rejection.
    spawnFailure.catch(() => {});
    // Without an 'error' listener a failed spawn (EACCES on a non-executable
    // binary, ENOEXEC on a corrupt one) becomes an unhandled 'error' event and
    // takes the extension host down. Surface it in the Output channel + a
    // toast, mark the daemon idle, and do NOT trigger crash-recovery: retrying
    // the same unspawnable binary would just loop.
    child.once('error', (err: Error) => {
      output.appendLine(`[daemon!] failed to spawn ${this.binary.path}: ${err.message}`);
      if (this.child !== child) return;
      this.child = undefined;
      this.setState({ status: 'idle', lock: undefined });
      void vscode.window.showErrorMessage(
        `SuperBased: failed to start the daemon (${err.message}). Check the Output channel.`,
      );
      spawnErrored = true;
      rejectSpawn(err);
    });
    child.once('exit', (code, signal) => {
      output.appendLine(`Daemon exited (code=${code} signal=${signal})`);
      if (this.child !== child) return;
      this.child = undefined;
      const exited = this.state.lock;
      this.setState({ status: 'idle', lock: undefined });
      if (!this.isStopping && this.canAutoSpawn()) {
        void this.afterManagedExit(exited);
      }
    });
    this.child = child;
    this.setState({
      status: 'managed',
      lock: child.pid
        ? {
            pid: child.pid,
            started_at: new Date().toISOString(),
            db_path: '',
            binary_path: this.binary.path,
          }
        : undefined,
    });

    // Wait for the dashboard to come up before returning. The Go side
    // emits a "dashboard listening at …" line on stderr; we wait on
    // an HTTP probe instead — narrower contract.
    try {
      await Promise.race([withBackoff(() => this.client.health()), spawnFailure]);
      output.appendLine(`Daemon dashboard ready at ${this.client.url('/')}`);
      this.restartAttempt = 0;
      // Keep the daemon's own lock (its database), so an exit can be told
      // apart from a restart that handed over to a new copy (successorLock).
      const ownLock = child.pid
        ? (await readLiveLocks(dbDirDefault())).find((l) => l.pid === child.pid)
        : undefined;
      if (ownLock && this.child === child) this.setState({ lock: ownLock });
    } catch (err) {
      // If the spawn itself failed, the 'error' handler above already surfaced
      // the accurate toast and marked the daemon idle; returning here keeps
      // that the ONLY user-facing signal and avoids the full retry delay.
      if (spawnErrored) return;
      // A build or selection without the dashboard starts headless: its
      // lock says so, and that is the state to show, not an error.
      const own = child.pid
        ? (await readLiveLocks(dbDirDefault())).find((l) => l.pid === child.pid)
        : undefined;
      if (own?.no_dashboard && this.child === child) {
        output.appendLine(noDashboardDetail(own));
        this.setState({ lock: own });
        this.restartAttempt = 0;
        void vscode.window.showInformationMessage(
          'SuperBased: the daemon started without a dashboard - capture and the proxy run; the dashboard and the sidebar stay off.',
        );
        return;
      }
      output.appendLine(`Daemon health probe failed: ${(err as Error).message}`);
      void vscode.window.showErrorMessage(
        `SuperBased: daemon started but dashboard did not respond on :${this.state.dashboardPort}. Check the Output channel.`,
      );
    }
  }

  /**
   * afterManagedExit runs when the daemon this extension started exits on
   * its own. A daemon that restarted itself by starting a new copy (native
   * Windows, L-495) leaves that copy running: attach to it. Otherwise the
   * exit is a crash and crash recovery takes over.
   */
  private async afterManagedExit(exited: LockInfo | undefined): Promise<void> {
    const successor = successorLock(await this.liveLocks(), exited);
    if (successor && !this.child) {
      output.appendLine(`Daemon PID ${exited?.pid ?? '?'} handed over to PID ${successor.pid} (a restart) - attaching`);
      this.restartAttempt = 0;
      this.setState({ status: 'attached', lock: successor });
      return;
    }
    this.scheduleCrashRecovery();
  }

  /**
   * Restart: the same restart as the dashboard's Restart control and
   * `observer restart`, which it runs. With no daemon running it offers
   * Start instead. The command decides how (in place, a new copy on
   * native Windows, or the service manager) and keeps routed AI sessions
   * connected where the daemon can hand its proxy port over.
   */
  async restart(): Promise<DaemonState> {
    const live = await this.liveLocks();
    if (live.length === 0 && this.state.status === 'idle') {
      const choice = await vscode.window.showInformationMessage(
        'SuperBased: no daemon is running, so there is nothing to restart.',
        'Start Daemon',
      );
      if (choice === 'Start Daemon') return this.start();
      return this.state;
    }
    const confirm = await vscode.window.showWarningMessage(
      'Restart SuperBased Observer now?',
      { modal: true, detail: RESTART_CONFIRM_DETAIL },
      'Restart',
    );
    if (confirm !== 'Restart') return this.state;
    output.appendLine(`Running ${this.binary.path} restart`);
    const outcome = await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: 'SuperBased: restarting Observer…' },
      () =>
        new Promise<ReturnType<typeof restartOutcome>>((resolve) => {
          let text = '';
          const cli = spawn(this.binary.path, ['restart'], {
            stdio: ['ignore', 'pipe', 'pipe'],
            env: process.env,
          });
          const take = (buf: Buffer) => {
            const chunk = buf.toString('utf8');
            text += chunk;
            output.appendLine(`[restart] ${chunk.trimEnd()}`);
          };
          cli.stdout?.on('data', take);
          cli.stderr?.on('data', take);
          cli.once('error', (err: Error) => resolve(restartOutcome(null, err.message)));
          cli.once('exit', (code) => resolve(restartOutcome(code, text)));
        }),
    );
    if (outcome.ok) {
      void vscode.window.showInformationMessage(outcome.message);
    } else {
      const choice = await vscode.window.showErrorMessage(outcome.message, 'Open Output Channel');
      if (choice === 'Open Output Channel') void vscode.commands.executeCommand('observer.showOutput');
    }
    return this.state;
  }

  private canAutoSpawn(): boolean {
    return this.state.mode === 'managed' || this.state.mode === 'auto';
  }

  private scheduleCrashRecovery(): void {
    const action = planNextRestart(this.restartAttempt);
    if (action.kind === 'escalate') {
      this.cancelPendingRecovery();
      this.restartAttempt = 0;
      void this.escalateCrash();
      return;
    }
    output.appendLine(
      `Scheduling crash recovery attempt ${action.attempt}/3 in ${action.delayMs}ms`,
    );
    this.cancelPendingRecovery();
    this.recoveryTimer = setTimeout(() => {
      this.recoveryTimer = undefined;
      this.restartAttempt = action.attempt;
      void this.attemptCrashRestart();
    }, action.delayMs);
  }

  private async attemptCrashRestart(): Promise<void> {
    if (this.isStopping || !this.canAutoSpawn()) return;
    output.appendLine(`Crash-recovery restart attempt ${this.restartAttempt}/3`);
    try {
      await this.spawnDaemon();
    } catch (err) {
      output.appendLine(`Restart attempt failed synchronously: ${(err as Error).message}`);
      this.scheduleCrashRecovery();
    }
  }

  private async escalateCrash(): Promise<void> {
    const message =
      'SuperBased: daemon crashed 4 times in a row - auto-restart paused. Check the Output channel.';
    const choice = await vscode.window.showErrorMessage(
      message,
      'Open Output Channel',
      'Retry',
    );
    if (choice === 'Open Output Channel') {
      void vscode.commands.executeCommand('observer.showOutput');
    } else if (choice === 'Retry') {
      void this.attemptCrashRestart();
    }
  }

  private cancelPendingRecovery(): void {
    if (this.recoveryTimer) {
      clearTimeout(this.recoveryTimer);
      this.recoveryTimer = undefined;
    }
  }

  private setState(patch: Partial<DaemonState>): void {
    this.state = { ...this.state, ...patch };
    this._onDidChangeState.fire(this.state);
  }

  dispose(): void {
    this.cancelPendingRecovery();
    if (this.state.status === 'managed' && this.child) {
      this.isStopping = true;
      try {
        this.child.kill('SIGTERM');
      } catch {
        /* best effort */
      }
    }
    this._onDidChangeState.dispose();
  }
}
