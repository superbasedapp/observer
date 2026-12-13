// Component test of the Settings usage telemetry card (v1.49.2). F3: the
// switch shows the person's own setting while the Sending line shows what
// the daemon really does, so a server pause reads "paused", never "on".
// NODE-F12: a refused endpoint override shows as a warning. F5: the card does
// not promise a machines page. Rendered with react-dom/server; the settings
// read is answered from the shared query cache.

import { before, test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { UsageTelemetryCard, TelemetryState } from "@/pages/settings/UsageTelemetryCard";
import { apiCache } from "@/lib/useApi";
import { buildUrl } from "@/lib/api";
import { TELEMETRY_SETTINGS_PATH, type TelemetrySettings } from "@/lib/telemetryApi";

const settings: TelemetrySettings = {
  tier: "baseline",
  enabled: true,
  active: true,
  local_active: true,
  effective_tier: "baseline",
  rule: "on_by_default",
  reason: "on by default (not signed in to SuperBased Cloud); turn it off with observer telemetry consent off",
  signed_in: false,
  consented: false,
  server: { checked: true, checked_at: "2026-12-11T10:00:00Z", max_tier: "deep", paused: false, limited: false, stopped: false },
  kill_switch: false,
  endpoint: "https://cloud.superbased.app",
  endpoint_source: "default",
  reporter: false,
  choices: ["off", "baseline", "enrichment", "deep"],
  deep_disclosure: "",
  deep_digest: "",
  live: true,
};

const paused: TelemetrySettings = {
  ...settings,
  active: false,
  effective_tier: "off",
  rule: "paused_by_server",
  reason: "paused: the telemetry server is not accepting usage telemetry right now",
  server: { ...settings.server!, max_tier: "off", paused: true },
  endpoint_warning: "OBSERVER_TELEMETRY_ENDPOINT is not https, so it is ignored; the default server is used.",
};

before(async () => {
  await apiCache.fetch(buildUrl(TELEMETRY_SETTINGS_PATH), async () => paused);
});

test("a server pause: the switch shows your setting, Sending says paused, with the reason", () => {
  const html = renderToStaticMarkup(<UsageTelemetryCard readOnly />);
  assert.match(html, /data-state="on"/, "the switch reflects the person's own setting");
  assert.match(html, /data-sending="paused"/);
  assert.match(html, /Your setting/);
  assert.match(html, /On, Standard/);
  assert.match(html, /Paused by the telemetry server\. It resumes on its own/);
  assert.match(html, /Paused: the telemetry server is not accepting usage telemetry right now\./);
  assert.doesNotMatch(html, /On, at the Standard level/);
});

test("a refused endpoint override shows as a warning on the card", () => {
  const html = renderToStaticMarkup(<UsageTelemetryCard readOnly />);
  assert.match(html, /data-testid="telemetry-endpoint-warning"/);
  assert.match(html, /is not https, so it is ignored/);
});

// Before the server answers, the card promises no machines page: linking
// shows only where the server offers it.
test("the card copy promises no machines page before the server answers, and lists what is never sent", () => {
  const html = renderToStaticMarkup(<UsageTelemetryCard readOnly />);
  assert.doesNotMatch(html, /\/machines/);
  assert.doesNotMatch(html, /your machines and your usage show on/);
  assert.match(html, /never\s+prompt or output text, code, file contents, file paths, project names or commands/);
});

test("TelemetryState: sending, stopped, lowered, off", () => {
  const on = renderToStaticMarkup(<TelemetryState settings={settings} />);
  assert.match(on, /On, at the Standard level\./);
  assert.doesNotMatch(on, /on by default \(not signed in/i, "no reason line when plainly on");

  const stopped = renderToStaticMarkup(
    <TelemetryState settings={{ ...settings, active: false, effective_tier: "off", rule: "stopped_by_server", reason: "stopped: restart Observer to try again" }} />,
  );
  assert.match(stopped, /Stopped: the telemetry server refused this install\./);
  assert.match(stopped, /Stopped: restart Observer to try again\./);

  const lowered = renderToStaticMarkup(
    <TelemetryState
      settings={{ ...settings, tier: "deep", effective_tier: "baseline", server: { ...settings.server!, max_tier: "baseline", limited: true } }}
    />,
  );
  assert.match(lowered, /On, Diagnostics/);
  assert.match(lowered, /the telemetry server lowers your Diagnostics level/);

  const off = renderToStaticMarkup(
    <TelemetryState settings={{ ...settings, tier: "off", active: false, local_active: false, effective_tier: "off", rule: "tier_off", reason: "off: the consent tier is off" }} />,
  );
  assert.match(off, /Off\. Nothing is sent\./);
});

test("TelemetryState: before the server's first answer it is waiting, not on (review N4)", () => {
  const html = renderToStaticMarkup(
    <TelemetryState settings={{ ...settings, server: { ...settings.server!, checked: false, checked_at: "", max_tier: "" } }} />,
  );
  assert.match(html, /Not sending yet: waiting for the telemetry server&#x27;s first answer\./);
  assert.doesNotMatch(html, /On, at the Standard level/);
  assert.doesNotMatch(html, /on by default \(not signed in/i, "the local reason is not shown under a wait");
});

test("TelemetryState: the events a server pause dropped are counted, never hidden", () => {
  const none = renderToStaticMarkup(<TelemetryState settings={settings} />);
  assert.doesNotMatch(none, /telemetry-pause-dropped/);
  const html = renderToStaticMarkup(<TelemetryState settings={{ ...paused, pause_dropped: 3, pause_dropped_at: "2026-12-11T09:00:00Z" }} />);
  assert.match(html, /data-testid="telemetry-pause-dropped"/);
  assert.match(html, /3 events that were ready to send were dropped because the telemetry server paused or limited usage telemetry first\. They are never sent\. Last: 2026-12-11T09:00:00Z\./);
});
