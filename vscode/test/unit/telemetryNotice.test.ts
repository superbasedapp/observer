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
