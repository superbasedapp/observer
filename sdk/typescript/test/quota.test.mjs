// AI gateway wave 2 (lane W2-BUDSCOPE): the customer governance API client.
// getQuota / getUsageLedger read the org's /v1/sdk routes with the SDK key,
// refuse a missing or doubled subject, and surface the org's off switch.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";

import { InMemorySpanExporter } from "@opentelemetry/sdk-trace-base";

import * as sb from "../dist/esm/index.js";
import { reset, startStub } from "./helpers.mjs";

beforeEach(reset);

const QUOTA = {
  api_version: "v1",
  subject: { level: "customer", id: "cust-9" },
  windows: [{ window: "monthly", window_value: "2026-11", limits: [{ unit: "usd", cap: 10, committed: 3.25, remaining: 6.75 }] }],
};

test("getQuota reads the org with the key", async () => {
  const gw = await startStub();
  try {
    gw.handler = (r) => (r.path.startsWith("/v1/sdk/quota") ? { body: QUOTA } : undefined);
    sb.init({ exporter: new InMemorySpanExporter(), destination: "online", orgUrl: gw.url, apiKey: "sk" });
    const q = await sb.getQuota({ customer: "cust-9" });
    assert.equal(q.windows[0].limits[0].remaining, 6.75);
    const req = gw.requests.at(-1);
    assert.equal(req.path, "/v1/sdk/quota?customer=cust-9");
    assert.equal(req.headers.authorization, "Bearer sk");
    assert.equal(req.headers["x-sbo-sdk-api-version"], "1");
    await sb.getQuota({ endUser: "alice" });
    assert.equal(gw.requests.at(-1).path, "/v1/sdk/quota?end_user=alice");
  } finally {
    await gw.close();
  }
});

test("the subject must be exactly one", async () => {
  await assert.rejects(sb.getQuota({}), RangeError);
  await assert.rejects(sb.getQuota({ customer: "a", endUser: "b" }), RangeError);
});

test("the off switch and errors", async () => {
  const gw = await startStub();
  try {
    sb.init({ exporter: new InMemorySpanExporter(), destination: "online", orgUrl: gw.url, apiKey: "sk" });
    gw.reply({ error: "customer_api_disabled", message: "off" }, 404);
    await assert.rejects(sb.getQuota({ customer: "c" }), sb.CustomerAPIDisabledError);
    gw.reply({ error: "internal" }, 500);
    await assert.rejects(sb.getQuota({ customer: "c" }), sb.QuotaError);
  } finally {
    await gw.close();
  }
});

test("getUsageLedger pages", async () => {
  const gw = await startStub();
  try {
    gw.handler = (r) =>
      r.path.includes("cursor=n1")
        ? { body: { entries: [{ request_id: "r1" }], next_cursor: "" } }
        : { body: { entries: [{ request_id: "r2", requests: 1 }], next_cursor: "n1" } };
    sb.init({ exporter: new InMemorySpanExporter(), destination: "online", orgUrl: gw.url, apiKey: "sk" });
    let page = await sb.getUsageLedger({ customer: "c" }, { limit: 1 });
    assert.equal(page.entries[0].request_id, "r2");
    assert.equal(gw.requests.at(-1).path, "/v1/sdk/usage-ledger?customer=c&limit=1");
    page = await sb.getUsageLedger({ customer: "c" }, { limit: 1, cursor: page.next_cursor });
    assert.equal(page.next_cursor, "");
    await assert.rejects(sb.getUsageLedger({ customer: "c" }, { limit: 501 }), RangeError);
  } finally {
    await gw.close();
  }
});

test("it needs the online destination", async () => {
  const machine = await startStub();
  try {
    sb.init({ exporter: new InMemorySpanExporter(), destination: "local", nodeUrl: machine.url });
    await assert.rejects(sb.getQuota({ customer: "c" }), sb.QuotaError);
    assert.equal(machine.requests.length, 0);
  } finally {
    await machine.close();
  }
});
