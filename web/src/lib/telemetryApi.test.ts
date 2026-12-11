import assert from "node:assert/strict";
import test from "node:test";

import { cleanLinkCode, endpointHost, machineSystem, TELEMETRY_SWITCH_FIELDS, viewURLKeepsTokenInFragment } from "./telemetryApi.ts";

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
