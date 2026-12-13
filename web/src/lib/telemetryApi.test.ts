import assert from "node:assert/strict";
import test from "node:test";

import {
  RULE_PAUSED_BY_SERVER,
  RULE_STOPPED_BY_SERVER,
  TELEMETRY_SWITCH_FIELDS,
  cleanLinkCode,
  endpointHost,
  machineSystem,
  pauseDroppedLine,
  sendingLine,
  sentence,
  telemetryEffective,
  telemetryErrorText,
  tierLabel,
  viewURLKeepsTokenInFragment,
} from "./telemetryApi.ts";

test("endpointHost names the host a person recognizes", () => {
  assert.equal(endpointHost("https://cloud.superbased.app"), "cloud.superbased.app");
  assert.equal(endpointHost("https://scalebare.dns.army:48189/"), "scalebare.dns.army:48189");
  assert.equal(endpointHost(""), "cloud.superbased.app");
  assert.equal(endpointHost(null), "cloud.superbased.app");
  assert.equal(endpointHost("not a url"), "not a url");
});

test("machineSystem joins what is known", () => {
  assert.equal(machineSystem({ os: "linux", arch: "amd64" }), "linux/amd64");
  assert.equal(machineSystem({ os: "darwin", arch: "" }), "darwin");
  assert.equal(machineSystem({ os: "", arch: "" }), "-");
});

test("cleanLinkCode trims a pasted code and leaves the rest to the daemon", () => {
  assert.equal(cleanLinkCode("  sbl-7Q2MX-0K4RA-PZ9WE-H3VTN \n"), "sbl-7Q2MX-0K4RA-PZ9WE-H3VTN");
  assert.equal(cleanLinkCode(""), "");
});

test("the card owns the raw switch fields, so AI Apps does not show them", () => {
  assert.deepEqual(TELEMETRY_SWITCH_FIELDS, ["Telemetry.Tier", "Telemetry.Enabled"]);
});

test("a view token travels in the fragment only, never the query string", () => {
  const tok = "sbv-ABCDEFGHJKMNPQRSTVWXYZ0123456789ABCDEFGHJKMNPQRSTVWX";
  assert.equal(viewURLKeepsTokenInFragment(`https://r.example:48189/me/telemetry/#token=${tok}`, tok), true);
  assert.equal(viewURLKeepsTokenInFragment(`https://r.example:48189/me/telemetry/?token=${tok}`, tok), false);
  assert.equal(viewURLKeepsTokenInFragment(`https://r.example:48189/me/telemetry/?token=${tok}#token=${tok}`, tok), false);
});

// F3: the switch shows the person's setting; the sending state is what the
// daemon really does, never "on" from the local consent alone.
const newer = {
  tier: "baseline",
  active: true,
  local_active: true,
  effective_tier: "baseline",
  rule: "on_by_default",
  reason: "on by default (not signed in to SuperBased Cloud); turn it off with observer telemetry consent off",
  server: { checked: true, checked_at: "2026-12-11T10:00:00Z", max_tier: "deep", paused: false, limited: false, stopped: false },
};

test("telemetryEffective: sending at the effective tier", () => {
  const e = telemetryEffective(newer);
  assert.equal(e.localOn, true);
  assert.equal(e.sending, "sending");
  assert.equal(e.tier, "baseline");
  assert.equal(sendingLine(e), "On, at the Standard level.");
});

test("telemetryEffective: a server pause keeps the setting on and says paused", () => {
  const e = telemetryEffective({
    ...newer,
    active: false,
    effective_tier: "off",
    rule: RULE_PAUSED_BY_SERVER,
    reason: "paused: the telemetry server is not accepting usage telemetry right now",
    server: { ...newer.server, max_tier: "off", paused: true },
  });
  assert.equal(e.localOn, true, "the switch still shows the person's setting");
  assert.equal(e.sending, "paused");
  assert.equal(e.tier, "off");
  assert.match(sendingLine(e), /^Paused by the telemetry server\. It resumes on its own/);
  assert.equal(e.reason, "Paused: the telemetry server is not accepting usage telemetry right now.");
});

test("telemetryEffective: a server refusal is stopped, never on", () => {
  const e = telemetryEffective({ ...newer, active: false, effective_tier: "off", rule: RULE_STOPPED_BY_SERVER, reason: "stopped: restart to retry" });
  assert.equal(e.sending, "stopped");
  assert.match(sendingLine(e), /refused this install/);
  // The server flag alone (rule from an earlier row) still reads stopped.
  assert.equal(telemetryEffective({ ...newer, active: false, rule: "", server: { ...newer.server, stopped: true } }).sending, "stopped");
});

test("telemetryEffective: a lower level from the server is limited", () => {
  const e = telemetryEffective({
    ...newer,
    tier: "deep",
    effective_tier: "baseline",
    server: { ...newer.server, max_tier: "baseline", limited: true },
  });
  assert.equal(e.sending, "limited");
  assert.equal(e.tier, "baseline");
  assert.equal(sendingLine(e), "On, at the Standard level: the telemetry server lowers your Diagnostics level.");
  // limited with nothing actually lowered is plain sending.
  assert.equal(telemetryEffective({ ...newer, server: { ...newer.server, limited: true } }).sending, "sending");
});

test("telemetryEffective: off, waiting for the notice, not asked yet", () => {
  const off = telemetryEffective({ ...newer, tier: "off", active: false, local_active: false, effective_tier: "off", rule: "tier_off" });
  assert.equal(off.localOn, false);
  assert.equal(off.sending, "off");
  assert.equal(sendingLine(off), "Off. Nothing is sent.");
  // A paused server does not turn a local off into "paused".
  assert.equal(telemetryEffective({ ...newer, active: false, local_active: false, rule: "tier_off", server: { ...newer.server, paused: true } }).sending, "off");
  const wait = telemetryEffective({ ...newer, active: false, local_active: false, rule: "notice_pending" });
  assert.equal(wait.sending, "waiting");
  // Before the server's first answer it is waiting, never sending (review
  // N4: the first ask failed while production was paused).
  const unasked = telemetryEffective({ ...newer, server: { ...newer.server, checked: false, checked_at: "" } });
  assert.equal(unasked.sending, "waiting");
  assert.equal(unasked.tier, "off");
  assert.equal(unasked.unchecked, true);
  assert.equal(sendingLine(unasked), "Not sending yet: waiting for the telemetry server's first answer.");
  assert.equal(sendingLine(wait), "Not sending yet.");
});

test("telemetryEffective: an older daemon's local answer is never shown as sending", () => {
  const e = telemetryEffective({ tier: "baseline", active: true, rule: "on_by_consent", reason: "on: you turned it on" });
  assert.equal(e.localOn, true);
  assert.equal(e.sending, "unknown");
  assert.equal(telemetryEffective({ tier: "off", active: false, rule: "tier_off" }).sending, "off");
});

test("tierLabel and sentence", () => {
  assert.equal(tierLabel("baseline"), "Standard");
  assert.equal(tierLabel("deep"), "Diagnostics");
  assert.equal(tierLabel("off"), "Off");
  assert.equal(tierLabel("future"), "future");
  assert.equal(sentence("off: the consent tier is off"), "Off: the consent tier is off.");
  assert.equal(sentence("Done."), "Done.");
  assert.equal(sentence(""), "");
});

test("telemetryErrorText: the daemon's words, a plain fallback, and the not-served case", () => {
  assert.equal(telemetryErrorText(403, '{"error":"Reload the page and try again."}'), "Reload the page and try again.");
  assert.equal(telemetryErrorText(500, "boom\n"), "boom");
  assert.equal(telemetryErrorText(502, ""), "Request failed (502).");
  assert.match(telemetryErrorText(404, ""), /not served by the Observer daemon/);
});

test("pauseDroppedLine: the events a server pause dropped, none, an older daemon", () => {
  assert.equal(pauseDroppedLine({}), "");
  assert.equal(pauseDroppedLine({ pause_dropped: 0, pause_dropped_at: "" }), "");
  assert.equal(
    pauseDroppedLine({ pause_dropped: 1, pause_dropped_at: "" }),
    "1 event that was ready to send was dropped because the telemetry server paused or limited usage telemetry first. They are never sent.",
  );
  assert.equal(
    pauseDroppedLine({ pause_dropped: 12, pause_dropped_at: "2026-12-11T09:00:00Z" }),
    "12 events that were ready to send were dropped because the telemetry server paused or limited usage telemetry first. They are never sent. Last: 2026-12-11T09:00:00Z.",
  );
});
