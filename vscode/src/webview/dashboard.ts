// Embedded dashboard webview.
//
// Hosts the existing React SPA (web/src) at http://127.0.0.1:<port>/
// inside a WebviewPanel. portMapping rewrites the iframe's loopback
// to the extension-host loopback so Remote-SSH / Codespaces work
// without operator intervention. Idle state surfaces a "Start Daemon"
// button that postMessages the host so the user can recover without
// leaving the panel. A daemon with no web app (headless plan phase 2)
// gets a card naming the CLI command for the page instead of an iframe.

import * as vscode from 'vscode';
import type { DaemonManager } from '../daemon';
import { generateNonce } from './nonce';
import { output } from '../output';
import { dashboardRoute, renderPanelHtml } from './dashboard-internals';

export { dashboardRoute } from './dashboard-internals';

const VIEW_TYPE = 'observerDashboard';
const TITLE = 'SuperBased Dashboard';

export class DashboardPanel implements vscode.Disposable {
  private static current: DashboardPanel | undefined;

  private readonly panel: vscode.WebviewPanel;
  private readonly daemon: DaemonManager;
  private readonly disposables: vscode.Disposable[] = [];
  private disposed = false;
  // The dashboard route the iframe opens (the walkthrough's "Choose
  // components" step opens /settings/components).
  private route: string;

  static createOrShow(daemon: DaemonManager, route = '/'): DashboardPanel {
    const column = vscode.window.activeTextEditor?.viewColumn ?? vscode.ViewColumn.Active;
    if (DashboardPanel.current) {
      DashboardPanel.current.route = dashboardRoute(route);
      DashboardPanel.current.panel.reveal(column);
      DashboardPanel.current.render();
      return DashboardPanel.current;
    }
    const port = daemon.getState().dashboardPort;
    const panel = vscode.window.createWebviewPanel(VIEW_TYPE, TITLE, column, {
      enableScripts: true,
      retainContextWhenHidden: true,
      portMapping: [{ webviewPort: port, extensionHostPort: port }],
      localResourceRoots: [],
    });
    DashboardPanel.current = new DashboardPanel(panel, daemon, dashboardRoute(route));
    return DashboardPanel.current;
  }

  private constructor(panel: vscode.WebviewPanel, daemon: DaemonManager, route: string) {
    this.panel = panel;
    this.daemon = daemon;
    this.route = route;

    this.panel.onDidDispose(() => this.dispose(), null, this.disposables);

    this.panel.webview.onDidReceiveMessage(
      (msg) => this.handleMessage(msg),
      null,
      this.disposables,
    );

    this.disposables.push(this.daemon.onDidChangeState(() => this.render()));

    this.render();
  }

  private render(): void {
    if (this.disposed) return;
    const state = this.daemon.getState();
    const nonce = generateNonce();
    this.panel.webview.html = renderPanelHtml(nonce, state, this.route);
  }

  private async handleMessage(msg: unknown): Promise<void> {
    if (!msg || typeof msg !== 'object') return;
    const cmd = (msg as { cmd?: unknown }).cmd;
    switch (cmd) {
      case 'startDaemon':
        output.appendLine('Dashboard webview requested daemon start');
        await this.daemon.start();
        this.render();
        return;
      case 'reload':
        this.render();
        return;
      case 'showOutput':
        void vscode.commands.executeCommand('observer.showOutput');
        return;
      default:
        output.appendLine(`Dashboard webview: unknown message cmd=${String(cmd)}`);
        return;
    }
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    DashboardPanel.current = undefined;
    while (this.disposables.length) {
      const d = this.disposables.pop();
      try {
        d?.dispose();
      } catch {
        /* best effort */
      }
    }
    this.panel.dispose();
  }
}
