// Pure page rendering for src/webview/dashboard.ts (no vscode import, so
// the unit suite can exercise it): which page the dashboard panel shows
// for a daemon state, and each page's HTML.

import type { DaemonState } from '../daemon';
import {
  headlessDaemon,
  NO_DASHBOARD_LABEL,
  noDashboardDetail,
  NO_WEB_APP_LABEL,
  noWebApp,
  noWebAppDetail,
} from '../daemon-internals';

const TITLE = 'SuperBased Dashboard';

function buildCsp(nonce: string): string {
  return [
    "default-src 'none'",
    "frame-src http://127.0.0.1:* https:",
    `script-src 'nonce-${nonce}'`,
    "style-src 'unsafe-inline'",
    "img-src data: https:",
  ].join('; ');
}

// dashboardRoute keeps a requested route to a same-origin path: one leading
// slash, no scheme or host, so a caller can never point the iframe elsewhere.
export function dashboardRoute(route: string): string {
  const r = (route || '/').trim();
  if (!r.startsWith('/') || r.startsWith('//') || r.includes('\\')) return '/';
  return r;
}

/** WebAppCommand is the CLI command that stands in for one web app page. */
export interface WebAppCommand {
  /** What the page shows, for the card's sentence. */
  readonly what: string;
  /** The command to run in a terminal. */
  readonly command: string;
}

// webAppCommands maps the routes the extension opens to the CLI command
// that shows the same thing, walked top-down; the first prefix that
// matches wins. The last row catches every other route.
const webAppCommands: ReadonlyArray<{ readonly prefix: string } & WebAppCommand> = [
  { prefix: '/settings/components', what: 'the components of this build', command: 'observer components status' },
  { prefix: '/messages', what: 'messages from your admin', command: 'observer api get /api/messages' },
  { prefix: '/apps', what: 'your AI apps', command: 'observer apps status' },
  { prefix: '/', what: 'the state of this machine', command: 'observer status' },
];

// A thread id the panel may put in a command: what the dashboard's own
// thread ids look like, nothing a shell would read as syntax.
const threadIdPattern = /^[A-Za-z0-9_-]{1,128}$/;

/**
 * webAppCommand is the CLI command for a dashboard route on a daemon with
 * no web app (headless plan phase 2). One conversation (/messages?thread=)
 * names its thread when the id is plain.
 */
export function webAppCommand(route: string): WebAppCommand {
  const r = dashboardRoute(route);
  const [pathPart, query = ''] = r.split('?', 2);
  const row = webAppCommands.find((c) => c.prefix === '/' || pathPart === c.prefix || pathPart.startsWith(`${c.prefix}/`));
  const picked = row ?? webAppCommands[webAppCommands.length - 1];
  if (picked.prefix === '/messages') {
    const thread = new URLSearchParams(query).get('thread');
    if (thread && threadIdPattern.test(thread)) {
      return { what: 'this conversation', command: `observer api get /api/messages/threads/${thread}` };
    }
  }
  return { what: picked.what, command: picked.command };
}

/**
 * renderPanelHtml picks the panel's page: idle (no daemon) offers a start,
 * a daemon that serves no dashboard (headless plan phase 0) says so
 * instead of framing a port nothing answers on, a daemon with no web app
 * (headless plan phase 2) names the CLI command for the page, and
 * otherwise the dashboard itself.
 */
export function renderPanelHtml(nonce: string, state: DaemonState, route = '/'): string {
  if (state.status === 'idle') return renderIdleHtml(nonce, state);
  if (headlessDaemon(state)) return renderNoDashboardHtml(nonce, state);
  if (noWebApp(state)) return renderNoWebAppHtml(nonce, state, route);
  return renderLiveHtml(nonce, state, route);
}

function renderLiveHtml(nonce: string, state: DaemonState, route = '/'): string {
  const csp = buildCsp(nonce);
  const iframeSrc = `http://127.0.0.1:${state.dashboardPort}${dashboardRoute(route)}`;
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta http-equiv="Content-Security-Policy" content="${csp}" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${TITLE}</title>
    <style>
      html, body { margin: 0; padding: 0; height: 100%; background: var(--vscode-editor-background); color: var(--vscode-editor-foreground); font-family: var(--vscode-font-family); }
      iframe { width: 100%; height: 100%; border: 0; }
    </style>
  </head>
  <body>
    <iframe
      src="${iframeSrc}"
      sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-downloads"
      title="${TITLE}"
    ></iframe>
    <script nonce="${nonce}">
      // No-op: the script tag exists so future panel-side helpers
      // (toolbars, reload button, etc.) can be added without
      // reworking the CSP plumbing.
    </script>
  </body>
</html>`;
}

// The card page of the no-dashboard and no-web-app states (the idle page
// below keeps its own copy of the same styles).
function renderCardHtml(nonce: string, body: string, script: string): string {
  const csp = buildCsp(nonce);
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta http-equiv="Content-Security-Policy" content="${csp}" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${TITLE}</title>
    <style>
      html, body { margin: 0; padding: 0; height: 100%; background: var(--vscode-editor-background); color: var(--vscode-editor-foreground); font-family: var(--vscode-font-family); }
      .wrap { display: flex; align-items: center; justify-content: center; height: 100%; padding: 2rem; box-sizing: border-box; }
      .card { max-width: 32rem; padding: 2rem; border: 1px solid var(--vscode-panel-border); border-radius: 6px; background: var(--vscode-editorWidget-background); }
      h1 { margin: 0 0 0.5rem; font-size: 1.25rem; }
      p { margin: 0 0 1rem; line-height: 1.45; color: var(--vscode-descriptionForeground); }
      code { background: var(--vscode-textCodeBlock-background); padding: 0 0.3em; border-radius: 3px; font-family: var(--vscode-editor-font-family); }
      .cta { display: inline-block; padding: 0.5rem 0.9rem; border: 0; border-radius: 4px; background: var(--vscode-button-background); color: var(--vscode-button-foreground); cursor: pointer; text-decoration: none; font: inherit; }
      .cta:hover { background: var(--vscode-button-hoverBackground); }
      .meta { margin-top: 1rem; font-size: 0.85rem; color: var(--vscode-descriptionForeground); }
    </style>
  </head>
  <body>
    <div class="wrap">
      <div class="card">
${body}
      </div>
    </div>
    <script nonce="${nonce}">${script}</script>
  </body>
</html>`;
}

// escapeHtml keeps lock-derived text inert in the panel.
function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

function renderNoDashboardHtml(nonce: string, state: DaemonState): string {
  const body = `        <h1>${NO_DASHBOARD_LABEL}</h1>
        <p>${escapeHtml(noDashboardDetail(state.lock))}</p>
        <button class="cta" id="output-btn" type="button">Show Output</button>
        <p class="meta">Mode: <code>${state.mode}</code> · Proxy port: <code>${state.proxyPort}</code></p>`;
  const script = `
      const vscode = acquireVsCodeApi();
      document.getElementById('output-btn').addEventListener('click', () => vscode.postMessage({ cmd: 'showOutput' }));
    `;
  return renderCardHtml(nonce, body, script);
}

function renderNoWebAppHtml(nonce: string, state: DaemonState, route: string): string {
  const c = webAppCommand(route);
  const body = `        <h1>${NO_WEB_APP_LABEL}</h1>
        <p>${escapeHtml(noWebAppDetail(state.lock))}</p>
        <p>To see ${escapeHtml(c.what)}, run <code>${escapeHtml(c.command)}</code> in a terminal.</p>
        <button class="cta" id="output-btn" type="button">Show Output</button>
        <p class="meta">Mode: <code>${state.mode}</code> · Dashboard API port: <code>${state.dashboardPort}</code> · Proxy port: <code>${state.proxyPort}</code></p>`;
  const script = `
      const vscode = acquireVsCodeApi();
      document.getElementById('output-btn').addEventListener('click', () => vscode.postMessage({ cmd: 'showOutput' }));
    `;
  return renderCardHtml(nonce, body, script);
}

function renderIdleHtml(nonce: string, state: DaemonState): string {
  const csp = buildCsp(nonce);
  const hint =
    state.mode === 'detect'
      ? 'SuperBased is not running. Run <code>observer start</code> in a terminal, or change <code>observer.daemon.mode</code> to <code>managed</code> / <code>auto</code> to let the extension start it for you.'
      : 'SuperBased is not running. Click below to start the extension-managed daemon.';
  const cta =
    state.mode === 'detect'
      ? '<a class="cta" href="command:workbench.action.openSettings?%22observer.daemon.mode%22">Open SuperBased settings</a>'
      : '<button class="cta" id="start-btn" type="button">Start Daemon</button>';
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta http-equiv="Content-Security-Policy" content="${csp}" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${TITLE}</title>
    <style>
      html, body { margin: 0; padding: 0; height: 100%; background: var(--vscode-editor-background); color: var(--vscode-editor-foreground); font-family: var(--vscode-font-family); }
      .wrap { display: flex; align-items: center; justify-content: center; height: 100%; padding: 2rem; box-sizing: border-box; }
      .card { max-width: 32rem; padding: 2rem; border: 1px solid var(--vscode-panel-border); border-radius: 6px; background: var(--vscode-editorWidget-background); }
      h1 { margin: 0 0 0.5rem; font-size: 1.25rem; }
      p { margin: 0 0 1rem; line-height: 1.45; color: var(--vscode-descriptionForeground); }
      code { background: var(--vscode-textCodeBlock-background); padding: 0 0.3em; border-radius: 3px; font-family: var(--vscode-editor-font-family); }
      .cta { display: inline-block; padding: 0.5rem 0.9rem; border: 0; border-radius: 4px; background: var(--vscode-button-background); color: var(--vscode-button-foreground); cursor: pointer; text-decoration: none; font: inherit; }
      .cta:hover { background: var(--vscode-button-hoverBackground); }
      .meta { margin-top: 1rem; font-size: 0.85rem; color: var(--vscode-descriptionForeground); }
    </style>
  </head>
  <body>
    <div class="wrap">
      <div class="card">
        <h1>SuperBased Dashboard</h1>
        <p>${hint}</p>
        ${cta}
        <p class="meta">Mode: <code>${state.mode}</code> · Dashboard port: <code>${state.dashboardPort}</code> · Proxy port: <code>${state.proxyPort}</code></p>
      </div>
    </div>
    <script nonce="${nonce}">
      const vscode = acquireVsCodeApi();
      const btn = document.getElementById('start-btn');
      if (btn) {
        btn.addEventListener('click', () => {
          btn.disabled = true;
          btn.textContent = 'Starting…';
          vscode.postMessage({ cmd: 'startDaemon' });
        });
      }
    </script>
  </body>
</html>`;
}
