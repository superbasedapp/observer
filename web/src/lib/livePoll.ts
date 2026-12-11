// livePoll - keep a card that reads the SandHold node (the SandHold card's
// Profiles section) current while it is on screen. The cards used to read
// once, when they mounted, so a change made elsewhere never showed up until
// the page was reloaded.
//
// The rule is the one the other live cards follow (useApi's refreshMs, the
// plan box): read again every few seconds while the card is mounted and the
// tab is visible, never while the tab is hidden, once when the tab comes back
// or the window regains focus, never two reads at once, and not while the
// person is in the middle of something (an action in flight, an open editor).
// The timers and the document are passed in (PollEnv) so this runs under
// node --test with a fake clock. Pure: no React, no DOM.

/** LIVE_POLL_MS is how often a visible card reads again. */
export const LIVE_POLL_MS = 15_000;
/** LIVE_POLL_FOCUS_GAP_MS keeps focus and visibility changes, which fire together, to one read. */
export const LIVE_POLL_FOCUS_GAP_MS = 5_000;

/** livePollDue says whether a read may happen now: only while visible, and not within gapMs of the last. */
export function livePollDue(lastMs: number, nowMs: number, visible: boolean, gapMs: number): boolean {
  return visible && nowMs - lastMs >= gapMs;
}

/** PollEnv is what the poller needs from the page. */
export interface PollEnv {
  now(): number;
  /** visible is true while the tab is in the foreground. */
  visible(): boolean;
  setInterval(fn: () => void, ms: number): unknown;
  clearInterval(handle: unknown): void;
  /** onWake subscribes fn to the tab coming back and the window regaining focus; returns the unsubscribe. */
  onWake(fn: () => void): () => void;
}

/** browserEnv is the PollEnv of the real page. */
export function browserEnv(): PollEnv {
  return {
    now: () => Date.now(),
    visible: () => typeof document === "undefined" || document.visibilityState !== "hidden",
    setInterval: (fn, ms) => window.setInterval(fn, ms),
    clearInterval: (h) => window.clearInterval(h as number),
    onWake: (fn) => {
      document.addEventListener("visibilitychange", fn);
      window.addEventListener("focus", fn);
      return () => {
        document.removeEventListener("visibilitychange", fn);
        window.removeEventListener("focus", fn);
      };
    },
  };
}

/**
 * startLivePoll reads again by calling load every everyMs while the page is
 * visible and skip() is false; it returns the function that stops it. The
 * caller does the first read itself (the clock starts now). A read still in
 * flight is never overlapped. A load that throws is left to the caller (load
 * should catch its own errors); the poller only keeps running.
 */
export function startLivePoll(env: PollEnv, load: () => Promise<unknown> | unknown, everyMs: number, skip: () => boolean = () => false): () => void {
  let last = env.now();
  let inFlight = false;
  const run = (gapMs: number) => {
    if (inFlight || skip() || !livePollDue(last, env.now(), env.visible(), gapMs)) return;
    last = env.now();
    inFlight = true;
    const done = () => {
      inFlight = false;
    };
    try {
      Promise.resolve(load()).then(done, done);
    } catch {
      done();
    }
  };
  const handle = env.setInterval(() => run(Math.floor(everyMs / 2)), everyMs);
  const unwake = env.onWake(() => run(LIVE_POLL_FOCUS_GAP_MS));
  return () => {
    env.clearInterval(handle);
    unwake();
  };
}
