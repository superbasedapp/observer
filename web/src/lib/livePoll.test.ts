import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { LIVE_POLL_FOCUS_GAP_MS, LIVE_POLL_MS, livePollDue, startLivePoll, type PollEnv } from "./livePoll.ts";

// fakeEnv is a page with a clock the test moves, a tab that can be hidden, and
// timers it fires itself.
function fakeEnv() {
  const env = {
    t: 1_000_000,
    shown: true,
    timers: new Map<number, { fn: () => void; ms: number; next: number }>(),
    wake: new Set<() => void>(),
    nextId: 1,
    api: null as unknown as PollEnv,
    advance(ms: number) {
      const end = env.t + ms;
      for (;;) {
        let due: { fn: () => void; next: number; ms: number } | null = null;
        for (const x of env.timers.values()) if (x.next <= end && (!due || x.next < due.next)) due = x;
        if (!due) break;
        env.t = due.next;
        due.next += due.ms;
        due.fn();
      }
      env.t = end;
    },
    show(v: boolean) {
      env.shown = v;
      for (const f of [...env.wake]) f();
    },
  };
  env.api = {
    now: () => env.t,
    visible: () => env.shown,
    setInterval: (fn, ms) => {
      const id = env.nextId++;
      env.timers.set(id, { fn, ms, next: env.t + ms });
      return id;
    },
    clearInterval: (h) => void env.timers.delete(h as number),
    onWake: (fn) => {
      env.wake.add(fn);
      return () => void env.wake.delete(fn);
    },
  };
  return env;
}

const settle = () => new Promise<void>((r) => setImmediate(r));

test("livePollDue reads only while visible and not twice within the gap", () => {
  assert.equal(livePollDue(0, 10_000, true, 5_000), true);
  assert.equal(livePollDue(0, 4_999, true, 5_000), false);
  assert.equal(livePollDue(0, 60_000, false, 5_000), false, "never while the tab is hidden");
});

test("a visible card reads again every interval, not before", async () => {
  const env = fakeEnv();
  let n = 0;
  const stop = startLivePoll(env.api, () => void n++, LIVE_POLL_MS);
  env.advance(LIVE_POLL_MS - 1);
  assert.equal(n, 0, "the caller made the first read");
  env.advance(1);
  await settle();
  assert.equal(n, 1);
  for (let i = 2; i <= 4; i++) {
    env.advance(LIVE_POLL_MS);
    await settle();
    assert.equal(n, i, `after ${i} intervals`);
  }
  stop();
});

test("a hidden tab is not polled; coming back reads once", async () => {
  const env = fakeEnv();
  let n = 0;
  startLivePoll(env.api, () => void n++, LIVE_POLL_MS);
  env.shown = false;
  env.advance(LIVE_POLL_MS * 10);
  await settle();
  assert.equal(n, 0, "no read while hidden");
  env.show(true);
  await settle();
  assert.equal(n, 1, "one read when the tab returns");
  env.show(true); // focus fires with visibilitychange
  await settle();
  assert.equal(n, 1, "focus and visibility together are one read");
});

test("coming back to the tab soon after a read does not read again", async () => {
  const env = fakeEnv();
  let n = 0;
  startLivePoll(env.api, () => void n++, LIVE_POLL_MS);
  env.advance(LIVE_POLL_MS);
  await settle();
  assert.equal(n, 1);
  env.advance(LIVE_POLL_FOCUS_GAP_MS - 1);
  env.show(true);
  await settle();
  assert.equal(n, 1);
});

test("a read still in flight is never overlapped", async () => {
  const env = fakeEnv();
  let n = 0;
  let finish: () => void = () => {};
  startLivePoll(env.api, () => {
    n++;
    return new Promise<void>((r) => (finish = r));
  }, LIVE_POLL_MS);
  env.advance(LIVE_POLL_MS * 3);
  await settle();
  assert.equal(n, 1, "the slow read held the next ones back");
  finish();
  await settle();
  env.advance(LIVE_POLL_MS);
  await settle();
  assert.equal(n, 2);
});

test("skip holds the read back while the person is mid-action", async () => {
  const env = fakeEnv();
  let n = 0;
  let busy = true;
  startLivePoll(env.api, () => void n++, LIVE_POLL_MS, () => busy);
  env.advance(LIVE_POLL_MS * 2);
  await settle();
  assert.equal(n, 0);
  busy = false;
  env.advance(LIVE_POLL_MS);
  await settle();
  assert.equal(n, 1);
});

test("a failing read does not stop the poll, and stop() ends it and unsubscribes", async () => {
  const env = fakeEnv();
  let n = 0;
  const stop = startLivePoll(env.api, () => {
    n++;
    throw new Error("node unreachable");
  }, LIVE_POLL_MS);
  env.advance(LIVE_POLL_MS);
  await settle();
  env.advance(LIVE_POLL_MS);
  await settle();
  assert.equal(n, 2);
  stop();
  assert.equal(env.timers.size, 0);
  assert.equal(env.wake.size, 0);
  env.advance(LIVE_POLL_MS * 5);
  env.show(true);
  await settle();
  assert.equal(n, 2);
});

// The Profiles card must use the poller; it read once before (the bug).
test("the Profiles card polls through useLivePoll", () => {
  const profiles = readFileSync(new URL("../components/SandholdProfiles.tsx", import.meta.url), "utf8");
  assert.match(profiles, /useLivePoll\(load, /);
  assert.match(profiles, /if \(loadErr && !reply\)/, "keeps the list when a refresh fails");
  assert.match(profiles, /busy \|\| editing != null/);
});
