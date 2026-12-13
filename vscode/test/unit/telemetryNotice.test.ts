// Unit tests for src/telemetryNotice-internals.ts (TEL-S1): VS Code shows a
// pending usage telemetry notice once and records it only after the person
// acted on it; nothing is shown or recorded when it is not pending.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import {
  KEEP_ON,
  OPEN_DASHBOARD,
  TURN_OFF,
  noticeMessage,
  offerTelemetryNotice,
  type NoticeDeps,
  type TelemetryNoticeLite,
} from '../../src/telemetryNotice-internals';
import { Client } from '../../src/api/client';

function deps(notice: TelemetryNoticeLite | undefined, choice: string | undefined, record = true) {
  const calls: string[] = [];
  const d: NoticeDeps = {
    fetchNotice: async () => notice,
    show: async (message, actions) => {
      calls.push(`show:${actions.join('|')}`);
      assert.ok(message.length > 0);
      return choice;
    },
    recordShown: async () => {
      calls.push('record');
      return record;
    },
    turnOff: async () => {
      calls.push('off');
      return true;
    },
    openDashboard: () => calls.push('dashboard'),
    log: () => {},
  };
  return { d, calls };
}

const pending: TelemetryNoticeLite = { pending: true, recorded: false, text: 'Usage telemetry.\nIt is on by\ndefault.\n\nTurn it off.' };

describe('usage telemetry notice in VS Code', () => {
  test('not pending: nothing is shown or recorded', async () => {
    for (const n of [undefined, { pending: false, recorded: true, text: 'x' }, { pending: true, text: '' }]) {
      const { d, calls } = deps(n, KEEP_ON);
      assert.equal(await offerTelemetryNotice(d), 'not_pending');
      assert.deepEqual(calls, []);
    }
  });

  test('pending: shown, then recorded after the person acted', async () => {
    const { d, calls } = deps(pending, KEEP_ON);
    assert.equal(await offerTelemetryNotice(d), 'recorded');
    assert.deepEqual(calls, [`show:${TURN_OFF}|${OPEN_DASHBOARD}|${KEEP_ON}`, 'record']);
  });

  test('closing the notification still records it', async () => {
    const { d, calls } = deps(pending, undefined);
    assert.equal(await offerTelemetryNotice(d), 'recorded');
    assert.deepEqual(calls.slice(1), ['record']);
  });

  test('Turn off records the notice and turns telemetry off', async () => {
    const { d, calls } = deps(pending, TURN_OFF);
    assert.equal(await offerTelemetryNotice(d), 'turned_off');
    assert.deepEqual(calls.slice(1), ['record', 'off']);
  });

  test('Open dashboard opens it', async () => {
    const { d, calls } = deps(pending, OPEN_DASHBOARD);
    await offerTelemetryNotice(d);
    assert.deepEqual(calls.slice(1), ['record', 'dashboard']);
  });

  test('a daemon that did not record it says so', async () => {
    const { d } = deps(pending, KEEP_ON, false);
    assert.equal(await offerTelemetryNotice(d), 'not_recorded');
  });

  test('noticeMessage keeps paragraphs and undoes line wrapping', () => {
    assert.equal(noticeMessage(pending.text ?? ''), 'Usage telemetry. It is on by default.\n\nTurn it off.');
  });
});

describe('Client telemetry writes (TEL-S7)', () => {
  test('send the confirm token in the header and the cookie', async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const fakeFetch: typeof fetch = async (input, init) => {
      calls.push({ url: String(input), init });
      return new Response('{}', { status: 200 });
    };
    const c = new Client({ dashboardPort: 8081, fetchImpl: fakeFetch });
    assert.equal(await c.recordTelemetryNoticeShown(), true);
    assert.equal(await c.telemetryConsentOff(), true);
    assert.equal(calls.length, 2);
    const tokens = new Set<string>();
    for (const call of calls) {
      const h = call.init?.headers as Record<string, string>;
      assert.equal(call.init?.method, 'POST');
      assert.equal(h['Content-Type'], 'application/json');
      const tok = h['X-Observer-Confirm'];
      assert.match(tok ?? '', /^[0-9a-f]{64}$/);
      assert.equal(h.Cookie, `sb_remote_confirm=${tok}`);
      tokens.add(tok!);
    }
    assert.equal(tokens.size, 2, 'each write mints a fresh token');
  });

  test('report a refusal as not recorded', async () => {
    const fakeFetch: typeof fetch = async () => new Response('{"code":"confirm_token"}', { status: 403 });
    const c = new Client({ dashboardPort: 8081, fetchImpl: fakeFetch });
    assert.equal(await c.recordTelemetryNoticeShown(), false);
  });
});
