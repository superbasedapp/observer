// Unit tests for the "this daemon serves no dashboard" state (headless
// plan phase 0): the lock field, the gate every surface asks, the listen
// records that can still serve a dashboard beside a headless daemon, the
// client guard that sends nothing to a port nobody serves, and the panel
// page that replaces the dead iframe.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import * as os from 'node:os';
import * as path from 'node:path';
import * as fs from 'node:fs/promises';
import {
  attachedLock,
  dashboardGate,
  dashboardServed,
  headlessDaemon,
  NO_DASHBOARD_LABEL,
  noDashboardDetail,
  NO_WEB_APP_LABEL,
  noWebApp,
  noWebAppDetail,
  parseLockInfo,
  readLiveDashboardListens,
  type LockInfo,
} from '../../src/daemon-internals';
import { Client, NoDashboardError } from '../../src/api/client';
import { NO_DASHBOARD } from '../../src/apps-internals';
import { renderPanelHtml, webAppCommand } from '../../src/webview/dashboard-internals';
import type { DaemonState } from '../../src/daemon';

const base = { started_at: '2026-12-14T00:00:00Z', db_path: '/h/.observer/observer.db', binary_path: '/b/observer' };
const servedLock: LockInfo = { pid: 4242, ...base };
const headlessLock: LockInfo = { pid: 4242, ...base, no_dashboard: true };
const noWebAppLock: LockInfo = { pid: 4242, ...base, no_web_app: true };

function state(status: DaemonState['status'], lock?: LockInfo): DaemonState {
  return { mode: 'detect', status, lock, dashboardPort: 8821, proxyPort: 8820 };
}

describe('parseLockInfo no_dashboard', () => {
  test('reads no_dashboard true from the Go lock', () => {
    const info = parseLockInfo(JSON.stringify({ pid: 7, ...base, update_loop: true, no_dashboard: true }));
    assert.equal(info?.no_dashboard, true);
  });

  test('an older lock without the field serves a dashboard', () => {
    const info = parseLockInfo(JSON.stringify({ pid: 7, ...base }));
    assert.equal(info?.no_dashboard, undefined);
  });

  test('only a boolean true counts', () => {
    for (const v of ['true', 1, false, null]) {
      const info = parseLockInfo(JSON.stringify({ pid: 7, ...base, no_dashboard: v }));
      assert.equal(info?.no_dashboard, undefined, `no_dashboard=${JSON.stringify(v)}`);
    }
  });
});

describe('dashboardGate', () => {
  const rows: Array<[string, DaemonState, ReturnType<typeof dashboardGate>, boolean, boolean]> = [
    ['no daemon', state('idle'), 'idle', false, false],
    ['attached, dashboard served', state('attached', servedLock), 'served', true, false],
    ['managed, no lock yet', state('managed'), 'served', true, false],
    ['attached headless daemon', state('attached', headlessLock), 'no-dashboard', false, true],
    ['managed headless daemon', state('managed', headlessLock), 'no-dashboard', false, true],
  ];
  for (const [name, s, gate, served, headless] of rows) {
    test(name, () => {
      assert.equal(dashboardGate(s), gate);
      assert.equal(dashboardServed(s), served);
      assert.equal(headlessDaemon(s), headless);
    });
  }
});

describe('readLiveDashboardListens + attachedLock', () => {
  test('counts live listen records only, and a live one keeps the dashboard served', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'sbo-listen-'));
    try {
      assert.equal(await readLiveDashboardListens(dir, () => true), 0);
      assert.deepEqual(attachedLock(headlessLock, 0), headlessLock);

      await fs.writeFile(path.join(dir, 'dashboard-listen.json'), JSON.stringify({ addr: '127.0.0.1:8821', pid: 11 }));
      await fs.writeFile(path.join(dir, 'dashboard-listen.12.json'), JSON.stringify({ addr: '127.0.0.1:8822', pid: 12 }));
      await fs.writeFile(path.join(dir, 'dashboard-listen.13.json'), '{not json');
      await fs.writeFile(path.join(dir, 'dashboard-listen.14.json'), JSON.stringify({ addr: '', pid: 14 }));
      await fs.writeFile(path.join(dir, 'other.json'), JSON.stringify({ addr: '127.0.0.1:1', pid: 15 }));
      assert.equal(await readLiveDashboardListens(dir, (pid) => pid === 12), 1);
      assert.equal(await readLiveDashboardListens(dir, () => true), 2);
      assert.equal(await readLiveDashboardListens(dir, () => false), 0);

      const kept = attachedLock(headlessLock, 1);
      assert.equal(kept.no_dashboard, undefined);
      assert.equal(kept.pid, headlessLock.pid);
      assert.deepEqual(attachedLock(servedLock, 1), servedLock);
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  test('a missing directory has no listen records', async () => {
    assert.equal(await readLiveDashboardListens('/no/such/dir/for/sbo', () => true), 0);
  });
});

describe('Client dashboardServed guard', () => {
  test('sends nothing when no dashboard is served', async () => {
    let calls = 0;
    const fetchImpl = (async () => {
      calls++;
      return new Response('{}', { status: 200 });
    }) as typeof fetch;
    let served = false;
    const c = new Client({ dashboardPort: 8821, fetchImpl, dashboardServed: () => served });
    assert.equal(c.servesDashboard(), false);
    await assert.rejects(() => c.headline(1), NoDashboardError);
    await assert.rejects(() => c.health(), NoDashboardError);
    assert.equal(await c.postExtensionVersion('1.0.0'), false);
    assert.equal(calls, 0, 'no request may reach a port no dashboard serves');

    served = true;
    await c.health();
    assert.equal(calls, 1);
  });

  test('without the option the dashboard is assumed served', () => {
    assert.equal(new Client({ dashboardPort: 8821 }).servesDashboard(), true);
  });
});

describe('renderPanelHtml', () => {
  test('a headless daemon gets a no-dashboard card, not an iframe', () => {
    const html = renderPanelHtml('n0nce', state('attached', headlessLock));
    assert.ok(!html.includes('<iframe'), 'no dead iframe');
    assert.ok(html.includes(NO_DASHBOARD_LABEL));
    assert.ok(html.includes('PID 4242'));
    assert.ok(html.includes("'nonce-n0nce'"));
    assert.ok(html.includes('showOutput'));
  });

  test('a served dashboard is framed', () => {
    const html = renderPanelHtml('n0nce', state('attached', servedLock), '/settings/components');
    assert.ok(html.includes('<iframe'));
    assert.ok(html.includes('src="http://127.0.0.1:8821/settings/components"'));
  });

  test('no daemon keeps the idle card', () => {
    const html = renderPanelHtml('n0nce', state('idle'));
    assert.ok(!html.includes('<iframe'));
    assert.ok(html.includes('SuperBased is not running'));
  });
});

describe('no-dashboard copy', () => {
  test('names the cause and the way back', () => {
    const d = noDashboardDetail(headlessLock);
    assert.ok(d.includes('PID 4242'));
    assert.ok(d.includes('--no-dashboard'));
    assert.ok(d.includes('observer start'));
    assert.ok(noDashboardDetail().startsWith('The running SuperBased daemon serves no dashboard'));
  });

  test('the AI Apps command says so instead of failing', () => {
    assert.equal(NO_DASHBOARD.kind, 'no_dashboard');
    assert.equal(NO_DASHBOARD.openApps, false);
    assert.ok(NO_DASHBOARD.fix.includes('observer apps on'));
  });
});

// Headless plan phase 2: a daemon that serves its dashboard API but no web
// app. The views keep polling; only the panel changes.
describe('parseLockInfo no_web_app', () => {
  test('reads no_web_app true from the Go lock', () => {
    const info = parseLockInfo(JSON.stringify({ pid: 7, ...base, no_web_app: true }));
    assert.equal(info?.no_web_app, true);
    assert.equal(info?.no_dashboard, undefined);
  });

  test('an older lock without the field has a web app, and only a boolean true counts', () => {
    assert.equal(parseLockInfo(JSON.stringify({ pid: 7, ...base }))?.no_web_app, undefined);
    for (const v of ['true', 1, false, null]) {
      const info = parseLockInfo(JSON.stringify({ pid: 7, ...base, no_web_app: v }));
      assert.equal(info?.no_web_app, undefined, `no_web_app=${JSON.stringify(v)}`);
    }
  });
});

describe('noWebApp gate', () => {
  const bothLock: LockInfo = { ...headlessLock, no_web_app: true };
  const rows: Array<[string, DaemonState, boolean, ReturnType<typeof dashboardGate>]> = [
    ['no daemon', state('idle', noWebAppLock), false, 'idle'],
    ['web app served', state('attached', servedLock), false, 'served'],
    ['no web app: the API is still served', state('attached', noWebAppLock), true, 'served'],
    ['managed, no web app', state('managed', noWebAppLock), true, 'served'],
    ['no dashboard at all wins', state('attached', bothLock), false, 'no-dashboard'],
  ];
  for (const [name, s, want, gate] of rows) {
    test(name, () => {
      assert.equal(noWebApp(s), want);
      assert.equal(dashboardGate(s), gate);
    });
  }
});

describe('webAppCommand', () => {
  const rows: Array<[string, string]> = [
    ['/', 'observer status'],
    ['', 'observer status'],
    ['/sessions/abc', 'observer status'],
    ['/settings/components', 'observer components status'],
    ['/settings/components/extra', 'observer components status'],
    ['/settings/componentsx', 'observer status'],
    ['/messages', 'observer api get /api/messages'],
    ['/messages?thread=t_123-x', 'observer api get /api/messages/threads/t_123-x'],
    ['/messages?thread=a%3Bb', 'observer api get /api/messages'],
    ['/messages?thread=', 'observer api get /api/messages'],
    ['/apps', 'observer apps status'],
    ['https://evil.example/apps', 'observer status'],
    ['//evil.example/apps', 'observer status'],
  ];
  for (const [route, want] of rows) {
    test(`${JSON.stringify(route)} -> ${want}`, () => {
      assert.equal(webAppCommand(route).command, want);
    });
  }
});

describe('renderPanelHtml without a web app', () => {
  test('names the matching command instead of framing the page', () => {
    const html = renderPanelHtml('n0nce', state('attached', noWebAppLock), '/settings/components');
    assert.ok(!html.includes('<iframe'), 'no iframe of a page that is not there');
    assert.ok(html.includes(NO_WEB_APP_LABEL));
    assert.ok(html.includes('PID 4242'));
    assert.ok(html.includes('<code>observer components status</code>'));
    assert.ok(html.includes("'nonce-n0nce'"));
    assert.ok(html.includes('showOutput'));
  });

  test('the default route names observer status', () => {
    const html = renderPanelHtml('n0nce', state('managed', noWebAppLock));
    assert.ok(html.includes('<code>observer status</code>'));
  });

  test('a daemon with no dashboard keeps the no-dashboard card', () => {
    const html = renderPanelHtml('n0nce', state('attached', { ...headlessLock, no_web_app: true }));
    assert.ok(html.includes(NO_DASHBOARD_LABEL));
    assert.ok(!html.includes(NO_WEB_APP_LABEL));
  });

  test('the copy names the cause and the ways that still work', () => {
    const d = noWebAppDetail(noWebAppLock);
    assert.ok(d.includes('PID 4242'));
    assert.ok(d.includes('ui.webapp'));
    assert.ok(d.includes('online dashboard'));
    assert.ok(noWebAppDetail().startsWith('The running SuperBased daemon serves no web app'));
  });
});
