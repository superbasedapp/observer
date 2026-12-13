// Test of the one telemetry writer (TEL-S7): every POST to /api/telemetry/*
// from the dashboard carries the owner-local confirm token, and a refusal
// reads as the daemon's own words. fetch is stubbed; no DOM is needed (the
// token is minted through the command-job list, as on a fresh tab).

import { test } from "node:test";
import assert from "node:assert/strict";
import { telemetryPost } from "@/lib/telemetryWrite";

type Call = { url: string; method: string; headers: Headers; body: string };

function stubFetch(answer: (url: string) => Response): { calls: Call[]; restore: () => void } {
  const calls: Call[] = [];
  const orig = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, method: (init?.method ?? "GET").toUpperCase(), headers: new Headers(init?.headers), body: String(init?.body ?? "") });
    return answer(url);
  }) as typeof fetch;
  return { calls, restore: () => (globalThis.fetch = orig) };
}

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

test("a telemetry write sends the confirm token and JSON", async () => {
  const f = stubFetch((url) => (url.startsWith("/api/jobs") ? json(200, { confirm_token: "tok-123" }) : json(200, { ok: true })));
  try {
    const out = await telemetryPost<{ ok: boolean }>("/api/telemetry/consent", { tier: "off" });
    assert.deepEqual(out, { ok: true });
    const post = f.calls.find((c) => c.url === "/api/telemetry/consent")!;
    assert.equal(post.method, "POST");
    assert.equal(post.headers.get("X-Observer-Confirm"), "tok-123");
    assert.match(post.headers.get("Content-Type") ?? "", /^application\/json/);
    assert.deepEqual(JSON.parse(post.body), { tier: "off" });
  } finally {
    f.restore();
  }
});

test("a refused write throws the daemon's sentence; 404 says the dashboard is not the daemon's", async () => {
  const f = stubFetch((url) =>
    url.startsWith("/api/jobs")
      ? json(200, { confirm_token: "tok-123" })
      : url.endsWith("/link/new")
        ? json(403, { error: "Reload the page: the confirm token did not match." })
        : new Response("not found", { status: 404 }),
  );
  try {
    await assert.rejects(telemetryPost("/api/telemetry/link/new", {}), /Reload the page: the confirm token did not match\./);
    await assert.rejects(telemetryPost("/api/telemetry/notice/shown", { via: "dashboard" }), /not served by the Observer daemon/);
  } finally {
    f.restore();
  }
});
