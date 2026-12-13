// Component test of the usage telemetry notice. v1.49.2: it says what is sent
// (the terminal notice's "never sent" list, N2) and how to stop it, promises
// no machines page or linking (F5), shows a refused endpoint override (NODE-
// F12), and never shows "on" when the daemon is not sending (F3). Rendered
// with react-dom/server under node's test runner; the notice read is answered
// from the shared query cache.

import { before, test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import {
  type Notice,
  TelemetryNoticeBanner,
  TelemetryNoticeView,
  noticeDismissKey,
  recordNoticeShown,
  shouldShow,
} from "@/components/TelemetryNoticeBanner";
import { apiCache } from "@/lib/useApi";
import { buildUrl } from "@/lib/api";

before(async () => {
  await apiCache.fetch(buildUrl("/api/telemetry/notice"), async () => ({
    active: true,
    tier: "baseline",
    endpoint: "https://cloud.superbased.app",
    endpoint_source: "default",
    version: 4,
  }));
});

const base: Notice = { active: true, tier: "baseline", endpoint: "https://cloud.superbased.app", version: 4 };

function view(n: Notice): string {
  return renderToStaticMarkup(
    <MemoryRouter>
      <TelemetryNoticeView notice={n} onDismiss={() => {}} />
    </MemoryRouter>,
  );
}

test("the notice says what is sent, where, what never is, and how to stop it", () => {
  const html = renderToStaticMarkup(
    <MemoryRouter>
      <TelemetryNoticeBanner />
    </MemoryRouter>,
  );
  assert.match(html, /Usage telemetry is on\./);
  assert.match(html, /content-free counts/);
  assert.match(html, /cloud\.superbased\.app/);
  assert.match(html, /observer telemetry consent off/);
  assert.match(html, /href="\/settings\?section=account#telemetry"/);
});

test("the never-sent list is the terminal notice's (N2)", () => {
  const html = view(base);
  assert.match(html, /never sends prompt or output text, code, file contents, file paths, project names or commands/);
});

test("Diagnostics names what it adds instead of claiming never commands", () => {
  const html = view({ ...base, tier: "deep" });
  assert.match(html, /At the Standard level it never sends/);
  assert.match(html, /shortened, scrubbed command lines/);
});

// The notice promises no machines page or linking: they depend on the
// telemetry server, and the Settings card asks it (F5; notice version 4).
test("the notice promises no machines page or linking (F5)", () => {
  const html = view(base);
  assert.doesNotMatch(html, /\/machines/);
  assert.doesNotMatch(html, /See all your machines/);
  assert.doesNotMatch(html, /Link my machines/);
  assert.doesNotMatch(html, /[Ll]ink your other machines/);
  assert.doesNotMatch(html, /compare/);
  assert.match(html, />Settings, Account</);
});

test("why it is on: not signed in, or the person's own consent", () => {
  assert.match(view(base), /not signed in to SuperBased Cloud/);
  const own = view({ ...base, rule: "on_by_consent" });
  assert.match(own, /You turned it on\./);
  assert.doesNotMatch(own, /on by default/);
});

test("a consent recorded before notice 4 waits with its own reason (R2-M1)", () => {
  const pend = { ...base, active: false, pending: true, rule: "notice_pending", consented: true };
  const html = view(pend);
  assert.match(html, /starts again once you have seen this notice/);
  assert.match(html, /You turned it on\./);
  assert.doesNotMatch(html, /on by default/);
  assert.doesNotMatch(html, /signed in to SuperBased Cloud/);
  const signed = view({ ...pend, signed_in: true });
  assert.match(signed, /This machine is signed in to SuperBased Cloud; usage telemetry does not use that sign-in\./);
  assert.doesNotMatch(signed, /on by default/);
  assert.doesNotMatch(signed, /not signed in/);
});

test("a pending notice does not claim it is on yet", () => {
  const html = view({ ...base, active: false, pending: true });
  assert.doesNotMatch(html, /Usage telemetry is on\./);
  assert.match(html, /starts once you have seen this notice/);
});

test("a refused endpoint override shows as a warning; none when empty", () => {
  const warn = "OBSERVER_TELEMETRY_ENDPOINT is not https, so it is ignored; the default server is used.";
  const html = view({ ...base, endpoint_warning: warn });
  assert.match(html, /data-testid="telemetry-notice-endpoint-warning"/);
  assert.match(html, /is not https, so it is ignored/);
  assert.doesNotMatch(view({ ...base, endpoint_warning: "" }), /telemetry-notice-endpoint-warning/);
});

test("a pending notice always shows; an active one until dismissed; off or paused never", () => {
  const off = { active: false, tier: "baseline", endpoint: "", version: 4 };
  assert.equal(shouldShow({ ...off, pending: true }, true), true, "pending shows even if an older dismissal exists");
  assert.equal(shouldShow({ ...off, active: true }, false), true);
  assert.equal(shouldShow({ ...off, active: true }, true), false);
  assert.equal(shouldShow(off, false), false, "off (signed in without consent, kill switch) shows nothing");
  assert.equal(shouldShow({ ...off, rule: "paused_by_server" }, false), false, "a server pause is not on (F3)");
  assert.equal(shouldShow({ ...off, rule: "stopped_by_server" }, false), false, "a server refusal is not on (F3)");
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

test("the dismissal key follows the notice version, so notice 4 shows after notice 3 was dismissed", () => {
  assert.equal(noticeDismissKey(4), "sb_telemetry_notice_v4");
  assert.notEqual(noticeDismissKey(4), noticeDismissKey(3));
});
