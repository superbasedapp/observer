// Component test of the usage telemetry notice, version 2 (Rahul,
// 2026-12-03): it leads with what telemetry gives the person (their machines
// on the telemetry server's page, linked, compared), then one line on what
// is and is never sent and how to turn it off. Rendered with
// react-dom/server under node's test runner; the notice read is answered
// from the shared query cache.

import { before, test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { TelemetryNoticeBanner, recordNoticeShown, shouldShow } from "@/components/TelemetryNoticeBanner";
import { apiCache } from "@/lib/useApi";
import { buildUrl } from "@/lib/api";

before(async () => {
  await apiCache.fetch(buildUrl("/api/telemetry/notice"), async () => ({
    active: true,
    tier: "baseline",
    endpoint: "https://cloud.superbased.app",
    endpoint_source: "default",
    version: 3,
  }));
});

test("the notice leads with the benefit, then says what is sent and how to stop it", () => {
  const html = renderToStaticMarkup(
    <MemoryRouter>
      <TelemetryNoticeBanner />
    </MemoryRouter>,
  );
  assert.match(html, /See all your machines in one place/);
  assert.match(html, /cloud\.superbased\.app/);
  assert.match(html, /compare/);
  assert.match(html, /never prompts, code, file paths or\s+project names/);
  assert.match(html, /observer telemetry consent off/);
  assert.match(html, /href="\/settings\?section=account#telemetry"/);
  assert.ok(html.indexOf("See all your machines") < html.indexOf("content-free"), "benefit first, then what is sent");
});

test("why it is on: not signed in to SuperBased Cloud", () => {
  const html = renderToStaticMarkup(
    <MemoryRouter>
      <TelemetryNoticeBanner />
    </MemoryRouter>,
  );
  assert.match(html, /not signed in to SuperBased Cloud/);
});

test("a pending notice always shows; an active one until dismissed; off never", () => {
  const base = { active: false, tier: "baseline", endpoint: "", version: 3 };
  assert.equal(shouldShow({ ...base, pending: true }, true), true, "pending shows even if an older dismissal exists");
  assert.equal(shouldShow({ ...base, active: true }, false), true);
  assert.equal(shouldShow({ ...base, active: true }, true), false);
  assert.equal(shouldShow(base, false), false, "off (signed in without consent, kill switch) shows nothing");
  assert.equal(shouldShow(null, false), false);
});

test("recording the notice posts via=dashboard to the shown route", async () => {
  const calls: Array<[string, unknown]> = [];
  await recordNoticeShown((async (path: string, body?: unknown) => {
    calls.push([path, body]);
    return {} as never;
  }) as never);
  assert.deepEqual(calls, [["/api/telemetry/notice/shown", { via: "dashboard" }]]);
});
