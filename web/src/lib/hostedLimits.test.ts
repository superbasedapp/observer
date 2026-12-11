// Tests of the hosted spend limits' "set" flags (hostedLimits.ts): picking a
// value marks the key set so the save writes it even at the built-in value,
// and the SandHold note says whether SandHold applies the limit.

import { test } from "node:test";
import assert from "node:assert/strict";
import { hostedLimitNote, setHostedLimit } from "./hostedLimits.ts";

const kept = (run: number, daily: number) => ({
  max_run_minutes: 60,
  daily_box_minutes: 240,
  limits_set: { max_run_minutes: true, daily_box_minutes: false },
  kept_alive_limits: { max_run_minutes: run, daily_box_minutes: daily },
});

test("the note shows the number SandHold applies, an organization pin included", () => {
  // A pin of 1000 with nothing local: the field keeps 240, SandHold applies 1000.
  const pinned = { ...kept(0, 1000), limits_set: { max_run_minutes: false, daily_box_minutes: true } };
  const note = hostedLimitNote(pinned, "daily_box_minutes", true) ?? "";
  assert.match(note, /SandHold applies 1000 min/);
  assert.match(note, /240 min shown is what the time-limited rows use/);
  assert.doesNotMatch(note, /applies it too/);
  assert.match(hostedLimitNote(pinned, "daily_box_minutes", true, false) ?? "", /1000 min .*not the 240 min shown/);
  assert.match(hostedLimitNote(pinned, "max_run_minutes", true) ?? "", /SandHold applies no limit here/);
  assert.equal(hostedLimitNote(kept(60, 0), "max_run_minutes", true), "SandHold applies 60 min to its kept-alive box.");
  assert.equal(hostedLimitNote(kept(60, 0), "max_run_minutes", false), null, "no note without SandHold");
});

test("a pick is what SandHold then applies", () => {
  const next = setHostedLimit(kept(0, 0), "daily_box_minutes", 240);
  assert.deepEqual(next.kept_alive_limits, { max_run_minutes: 0, daily_box_minutes: 240 });
  assert.equal(hostedLimitNote(next, "daily_box_minutes", true), "SandHold applies 240 min to its kept-alive box.");
});

test("picking a value marks it set, even the built-in value", () => {
  const before = { max_run_minutes: 60, daily_box_minutes: 240, limits_set: { max_run_minutes: false, daily_box_minutes: false } };
  const next = setHostedLimit(before, "max_run_minutes", 60);
  assert.equal(next.max_run_minutes, 60);
  assert.deepEqual(next.limits_set, { max_run_minutes: true, daily_box_minutes: false });
  assert.deepEqual(before.limits_set, { max_run_minutes: false, daily_box_minutes: false }, "the input is not mutated");
});

test("a daemon that sends no flags gets none back", () => {
  const next = setHostedLimit({ max_run_minutes: 60, daily_box_minutes: 240 }, "daily_box_minutes", 480);
  assert.equal(next.daily_box_minutes, 480);
  assert.equal("limits_set" in next, false);
});

test("the SandHold note follows the flag", () => {
  const unset = { max_run_minutes: 60, daily_box_minutes: 240, limits_set: { max_run_minutes: false, daily_box_minutes: true } };
  assert.equal(hostedLimitNote(unset, "max_run_minutes", false), null, "no note without SandHold");
  assert.match(hostedLimitNote(unset, "max_run_minutes", true) ?? "", /not set.*SandHold applies no limit here/i);
  assert.match(hostedLimitNote(unset, "daily_box_minutes", true) ?? "", /SandHold applies it too/);
  assert.equal(hostedLimitNote({ max_run_minutes: 60, daily_box_minutes: 240 }, "max_run_minutes", true), null, "no flags, no claim");
});
