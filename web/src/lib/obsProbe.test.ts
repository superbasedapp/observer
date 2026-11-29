import { test } from "node:test";
import assert from "node:assert/strict";
import {
  OBS_PROBE_FAILURE_LIMIT,
  OBS_PROBE_INITIAL,
  OBS_PROBE_RULES,
  classifyObsFailure,
  obsProbeObserve,
  obsProbeStep,
  type ObsProbeOutcome,
  type ObsProbeState,
} from "./obsProbe.ts";

const run = (outcomes: ObsProbeOutcome[], from: ObsProbeState = OBS_PROBE_INITIAL): ObsProbeState =>
  outcomes.reduce(obsProbeStep, from);

// One case per row of OBS_PROBE_RULES, in table order.
test("each rule of the table, top to bottom", () => {
  const up = run(["up"]);
  const cases: { rule: string; from: ObsProbeState; o: ObsProbeOutcome; want: boolean | null; failures: number }[] = [
    { rule: "answered enabled", from: OBS_PROBE_INITIAL, o: "up", want: true, failures: 0 },
    { rule: "answered disabled", from: up, o: "disabled", want: false, failures: 0 },
    { rule: "the route is not there", from: up, o: "not_found", want: false, failures: 0 },
    { rule: "a failure before any enabled answer reads as off", from: OBS_PROBE_INITIAL, o: "failed", want: false, failures: 1 },
    { rule: "the last failure in a row turns it off", from: run(["up", "failed", "failed"]), o: "failed", want: false, failures: 3 },
    { rule: "a transient failure keeps the answer", from: up, o: "failed", want: true, failures: 1 },
  ];
  assert.deepEqual(
    cases.map((c) => c.rule),
    OBS_PROBE_RULES.map((r) => r.name),
    "one case per rule, in order",
  );
  for (const c of cases) {
    const got = obsProbeStep(c.from, c.o);
    assert.equal(got.up, c.want, c.rule);
    assert.equal(got.failures, c.failures, `${c.rule}: failures`);
  }
});

test("one blip keeps the AI apps group; three failures in a row drop it", () => {
  assert.equal(OBS_PROBE_FAILURE_LIMIT, 3);
  assert.equal(run(["up", "failed"]).up, true, "one blip");
  assert.equal(run(["up", "failed", "failed"]).up, true, "two blips");
  assert.equal(run(["up", "failed", "failed", "failed"]).up, false, "the third failure");
  assert.equal(run(["up", "failed", "failed", "up", "failed", "failed"]).up, true, "a success resets the count");
  assert.equal(run(["up", "failed", "failed", "failed", "failed"]).up, false, "stays off while failing");
  assert.equal(run(["up", "failed", "failed", "failed", "up"]).up, true, "back on when it answers");
});

test("a definite answer applies at once, even mid-blip", () => {
  assert.equal(run(["up", "not_found"]).up, false);
  assert.equal(run(["up", "disabled"]).up, false);
  assert.equal(run(["up", "failed", "disabled"]).up, false);
  assert.equal(run(["up", "disabled", "failed"]).up, false, "a failure after a definite off stays off");
});

test("before any enabled answer a failure reads as off, as it always did", () => {
  assert.equal(run([]).up, null);
  assert.equal(run(["failed"]).up, false);
  assert.equal(run(["failed", "up"]).up, true);
});

test("classifyObsFailure: a 404 or the HTML shell is definite, the rest transient", () => {
  assert.equal(classifyObsFailure({ status: 404 }), "not_found");
  assert.equal(classifyObsFailure(new SyntaxError("Unexpected token <")), "not_found");
  assert.equal(classifyObsFailure({ status: 502 }), "failed");
  assert.equal(classifyObsFailure(new TypeError("Failed to fetch")), "failed");
  assert.equal(classifyObsFailure(null), "failed");
});

test("obsProbeObserve counts each completed probe once", () => {
  const ok1 = obsProbeObserve(OBS_PROBE_INITIAL, { data: { enabled: true }, error: null, updatedAt: 10 });
  assert.equal(ok1.up, true);
  assert.equal(obsProbeObserve(ok1, { data: { enabled: true }, error: null, updatedAt: 10 }), ok1, "the same success again is nothing new");
  const e1 = new TypeError("Failed to fetch");
  const f1 = obsProbeObserve(ok1, { data: { enabled: true }, error: e1, updatedAt: 10 });
  assert.equal(f1.up, true);
  assert.equal(f1.failures, 1);
  assert.equal(obsProbeObserve(f1, { data: { enabled: true }, error: e1, updatedAt: 10 }), f1, "the same failure seen by a second reader");
  const f2 = obsProbeObserve(f1, { data: { enabled: true }, error: new TypeError("again"), updatedAt: 10 });
  const f3 = obsProbeObserve(f2, { data: { enabled: true }, error: new TypeError("and again"), updatedAt: 10 });
  assert.equal(f2.up, true);
  assert.equal(f3.up, false, "the third distinct failure turns it off");
  const back = obsProbeObserve(f3, { data: { enabled: true }, error: null, updatedAt: 40 });
  assert.equal(back.up, true);
  assert.equal(back.failures, 0);
  assert.equal(obsProbeObserve(OBS_PROBE_INITIAL, { data: { enabled: false }, error: null, updatedAt: 5 }).up, false);
  assert.equal(obsProbeObserve(OBS_PROBE_INITIAL, { data: null, error: null, updatedAt: 0 }), OBS_PROBE_INITIAL);
});
