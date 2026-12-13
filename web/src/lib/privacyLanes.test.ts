import assert from "node:assert/strict";
import test from "node:test";

import { defaultOnCount, laneDefaultLabel, laneDefaultTone, lanesFrom } from "./privacyLanes.ts";

const answer = {
  lanes: [
    { id: "telemetry", name: "Usage telemetry", sends: "Counts", to: "cloud.superbased.app", when: "Every 15 minutes", default: "on", turn_off: "observer telemetry consent off" },
    { id: "pricing", name: "Price table", sends: "Nothing", to: "superbased.app", when: "Daily", default: "on", turn_off: "Set the feed off" },
    { id: "proxy", name: "Proxy", sends: "Your tool's requests", to: "Its provider", when: "When routed", default: "your tool's traffic", turn_off: "Unroute the tool" },
    { id: "osv", name: "Vulnerability databases", sends: "Nothing", to: "superbased.app", when: "Daily", default: "after you accept", turn_off: "Withdraw" },
  ],
};

test("lanesFrom keeps the daemon's order and every field", () => {
  const lanes = lanesFrom(answer)!;
  assert.deepEqual(
    lanes.map((l) => l.id),
    ["telemetry", "pricing", "proxy", "osv"],
  );
  assert.equal(lanes[0]!.turn_off, "observer telemetry consent off");
  assert.equal(defaultOnCount(lanes), 2);
});

test("lanesFrom: an older daemon's answer is no list, never an empty one", () => {
  assert.equal(lanesFrom(null), null);
  assert.equal(lanesFrom(undefined), null);
  assert.equal(lanesFrom("<!doctype html>"), null);
  assert.equal(lanesFrom({}), null);
  assert.equal(lanesFrom({ lanes: "x" }), null);
  assert.deepEqual(lanesFrom({ lanes: [] }), []);
});

test("lanesFrom drops a row with no name and fills missing text", () => {
  const lanes = lanesFrom({ lanes: [{ id: "a" }, { name: "B", default: 3 }, null] })!;
  assert.equal(lanes.length, 1);
  assert.deepEqual(lanes[0], { id: "B", name: "B", sends: "", to: "", when: "", default: "", turn_off: "" });
});

test("default words and tones", () => {
  assert.equal(laneDefaultLabel("on"), "On by default");
  assert.equal(laneDefaultLabel("your tool's traffic"), "Your tool's own traffic");
  assert.equal(laneDefaultLabel("after you accept"), "After you accept");
  assert.equal(laneDefaultLabel("when you ask"), "When you ask");
  assert.equal(laneDefaultLabel("off"), "Off");
  assert.equal(laneDefaultLabel("later"), "Later");
  assert.equal(laneDefaultLabel(""), "-");
  assert.equal(laneDefaultTone("on"), "warn");
  assert.equal(laneDefaultTone("your tool's traffic"), "info");
  assert.equal(laneDefaultTone("off"), "neutral");
});
