// Unit tests for the dashboard client token (security ledger PSA-1): the
// Client sends it on every write when its source holds one, never on a
// read, sends nothing when the source is empty (the switch is off), and
// drops a token the daemon refused so the next write re-reads the file.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { Client, DASHBOARD_TOKEN_HEADER, withHeader, type DashboardTokenSource } from '../../src/api/client';

const TOKEN = 'b'.repeat(64);

function source(value: string): DashboardTokenSource & { invalidations: number } {
  const s = {
    value,
    invalidations: 0,
    get(): string {
      return s.value;
    },
    invalidate(): void {
      s.invalidations++;
      s.value = '';
    },
  };
  return s;
}

function recorder(status = 200) {
  const calls: { url: string; init?: RequestInit }[] = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    calls.push({ url: String(input), init });
    if (calls.length === 1) {
      return new Response(JSON.stringify({ confirm_token: 'a'.repeat(64) }), { status: 200 });
    }
    return new Response(JSON.stringify({ message: { id: 42 } }), { status });
  };
  return { calls, fetchImpl };
}

function header(init: RequestInit | undefined, name: string): string | undefined {
  const h = init?.headers;
  if (h === undefined) return undefined;
  return new Headers(h as ConstructorParameters<typeof Headers>[0]).get(name) ?? undefined;
}

describe('dashboard client token', () => {
  test('a write carries the token; the read before it does not', async () => {
    const { calls, fetchImpl } = recorder();
    const c = new Client({ dashboardPort: 8081, fetchImpl, dashboardToken: source(TOKEN) });
    await c.ackMessage(42);
    assert.equal(calls.length, 2);
    assert.equal(header(calls[0]!.init, DASHBOARD_TOKEN_HEADER), undefined, 'the GET sent the token');
    assert.equal(header(calls[1]!.init, DASHBOARD_TOKEN_HEADER), TOKEN);
    // The route's own headers are kept.
    assert.equal(header(calls[1]!.init, 'X-Observer-Confirm'), 'a'.repeat(64));
  });

  test('no token: the write is sent as before', async () => {
    const { calls, fetchImpl } = recorder();
    const c = new Client({ dashboardPort: 8081, fetchImpl, dashboardToken: source('') });
    await c.ackMessage(42);
    assert.equal(header(calls[1]!.init, DASHBOARD_TOKEN_HEADER), undefined);
    const plain = recorder();
    await new Client({ dashboardPort: 8081, fetchImpl: plain.fetchImpl }).ackMessage(42);
    assert.equal(header(plain.calls[1]!.init, DASHBOARD_TOKEN_HEADER), undefined);
  });

  test('a refused token is dropped so the next write re-reads the file', async () => {
    const { fetchImpl } = recorder(401);
    const src = source(TOKEN);
    const c = new Client({ dashboardPort: 8081, fetchImpl, dashboardToken: src });
    await assert.rejects(() => c.ackMessage(42), /HTTP 401/);
    assert.equal(src.invalidations, 1);
  });

  test('withHeader sets one header on every headers shape', () => {
    assert.equal(header(withHeader({}, 'X-A', '1'), 'X-A'), '1');
    assert.equal(header(withHeader({ headers: { 'X-B': '2' } }, 'X-A', '1'), 'X-B'), '2');
    assert.equal(header(withHeader({ headers: new Headers({ 'X-B': '2' }) }, 'X-A', '1'), 'X-A'), '1');
    const arr = withHeader({ headers: [['x-a', 'old']] }, 'X-A', '1');
    assert.deepEqual(arr.headers, [['X-A', '1']]);
  });
});
