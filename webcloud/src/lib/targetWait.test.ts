import { test } from "node:test";
import assert from "node:assert/strict";
import { startTargetWait, targetWaitStep, TARGET_WAIT_RULES, type TargetWaitTimers } from "./targetWait.ts";

// fakeTimers is a clock that moves only when the test says, with the
// timers due by then run in order.
function fakeTimers() {
  let now = 0;
  let next = 1;
  const due = new Map<number, { at: number; fn: () => void }>();
  const timers: TargetWaitTimers = {
    setTimeout(fn, ms) {
      const id = next++;
      due.set(id, { at: now + ms, fn });
      return id;
    },
    clearTimeout(h) {
      due.delete(h as number);
    },
    now: () => now,
  };
  return {
    timers,
    pending: () => due.size,
    /** advance moves the clock by ms, running each timer due on the way
     * and letting the promises it started settle. */
    async advance(ms: number) {
      const end = now + ms;
      for (;;) {
        const first = [...due.entries()].sort((a, b) => a[1].at - b[1].at)[0];
        if (!first || first[1].at > end) break;
        due.delete(first[0]);
        now = first[1].at;
        first[1].fn();
        await flush();
      }
      now = end;
    },
  };
}

const flush = () => new Promise<void>((r) => setImmediate(r));

type View = { id: number; waiting: boolean };

test("the wait's pace: every 3 s for about 2 minutes, then every 30 s and slow", () => {
  assert.deepEqual(targetWaitStep(0), { until: 120_000, every: 3_000, slow: false });
  assert.deepEqual(targetWaitStep(119_999), { until: 120_000, every: 3_000, slow: false });
  assert.equal(targetWaitStep(120_000).every, 30_000);
  assert.equal(targetWaitStep(120_000).slow, true);
  assert.equal(targetWaitStep(10 * 3_600_000).every, 30_000);
  assert.equal(TARGET_WAIT_RULES[TARGET_WAIT_RULES.length - 1].until, Number.POSITIVE_INFINITY);
});

test("a wait polls, survives a failed read, and stops once the dashboard is ready", async () => {
  const clock = fakeTimers();
  const answers: Array<View | Error> = [new Error("502 at the edge"), { id: 2, waiting: true }, { id: 3, waiting: false }];
  let reads = 0;
  const seen: number[] = [];
  const slows: boolean[] = [];
  startTargetWait<View>({
    read: () => {
      reads++;
      const a = answers.shift();
      return a instanceof Error ? Promise.reject(a) : Promise.resolve(a!);
    },
    onView: (v) => seen.push(v.id),
    waiting: (v) => v.waiting,
    onSlow: (s) => slows.push(s),
    timers: clock.timers,
  });
  assert.equal(reads, 0, "nothing is read before the first delay");
  await clock.advance(2_999);
  assert.equal(reads, 0);
  await clock.advance(1);
  assert.equal(reads, 1, "the first re-read, which fails");
  assert.equal(clock.pending(), 1, "a failed read is tried again");
  await clock.advance(3_000);
  assert.equal(reads, 2);
  assert.deepEqual(seen, [2]);
  await clock.advance(3_000);
  assert.equal(reads, 3);
  assert.deepEqual(seen, [2, 3]);
  assert.equal(clock.pending(), 0, "ready: no more reads");
  await clock.advance(60_000);
  assert.equal(reads, 3);
  assert.deepEqual(slows, []);
});

test("a read that throws at once, or a throw in onView, is tried again like a failed read", async () => {
  const clock = fakeTimers();
  let reads = 0;
  let views = 0;
  const seen: number[] = [];
  startTargetWait<View>({
    read: () => {
      reads++;
      if (reads === 1) throw new Error("thrown, not rejected");
      return Promise.resolve({ id: reads, waiting: reads < 4 });
    },
    onView: (v) => {
      views++;
      if (views === 1) throw new Error("onView threw");
      seen.push(v.id);
    },
    waiting: (v) => v.waiting,
    onSlow: () => undefined,
    timers: clock.timers,
  });
  await clock.advance(3_000);
  assert.equal(reads, 1, "the first read throws");
  assert.equal(clock.pending(), 1, "and is tried again");
  await clock.advance(3_000);
  assert.equal(reads, 2, "onView throws on this one");
  assert.equal(clock.pending(), 1, "and that is tried again too");
  await clock.advance(6_000);
  assert.equal(reads, 4);
  assert.deepEqual(seen, [3, 4]);
  assert.equal(clock.pending(), 0, "ready: no more reads");
});

test("after about 2 minutes the wait turns slow and re-reads every 30 s", async () => {
  const clock = fakeTimers();
  let reads = 0;
  const slows: boolean[] = [];
  startTargetWait<View>({
    read: () => {
      reads++;
      return Promise.resolve({ id: reads, waiting: true });
    },
    onView: () => undefined,
    waiting: (v) => v.waiting,
    onSlow: (s) => slows.push(s),
    timers: clock.timers,
  });
  await clock.advance(120_000);
  assert.equal(reads, 40, "every 3 s for the first 2 minutes");
  assert.deepEqual(slows, [true], "told once that the wait is slow");
  await clock.advance(29_999);
  assert.equal(reads, 40);
  await clock.advance(1);
  assert.equal(reads, 41);
  await clock.advance(60_000);
  assert.equal(reads, 43);
  assert.deepEqual(slows, [true]);
});

test("stop ends the wait: no read after it, and a read in flight is dropped", async () => {
  const clock = fakeTimers();
  let reads = 0;
  let resolve: ((v: View) => void) | undefined;
  const seen: number[] = [];
  const stop = startTargetWait<View>({
    read: () => {
      reads++;
      return new Promise<View>((r) => {
        resolve = r;
      });
    },
    onView: (v) => seen.push(v.id),
    waiting: () => true,
    onSlow: () => undefined,
    timers: clock.timers,
  });
  await clock.advance(3_000);
  assert.equal(reads, 1);
  stop();
  resolve!({ id: 1, waiting: false });
  await flush();
  assert.deepEqual(seen, [], "a view read after stop is not delivered");
  await clock.advance(120_000);
  assert.equal(reads, 1);
  assert.equal(clock.pending(), 0);
});
