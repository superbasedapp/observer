// targetWait.ts - how the connect page waits for a dashboard that is being
// set up (NEWORG): it re-reads the request on a timer until the read says it
// no longer waits. A failed read is tried again at the same pace (the page
// must never stop on one bad answer: an API restart or a 502 at the edge);
// after about two minutes the page says so and re-reads every 30 seconds.
// Pure apart from the timers and clock it is handed, so a test drives it
// with fake ones; the page's hook only starts and stops it.

/** TargetWaitRule is one pace of the wait: up to `until` ms since it began,
 * re-read every `every` ms; `slow` says the page shows TARGET_WAIT_SLOW. */
export interface TargetWaitRule {
  until: number;
  every: number;
  slow: boolean;
}

/** TARGET_WAIT_RULES is the wait's pace, walked top-down, first match wins;
 * the last row matches everything. */
export const TARGET_WAIT_RULES: readonly TargetWaitRule[] = [
  { until: 120_000, every: 3_000, slow: false },
  { until: Number.POSITIVE_INFINITY, every: 30_000, slow: true },
];

/** targetWaitStep walks TARGET_WAIT_RULES for a wait elapsedMs old. */
export function targetWaitStep(elapsedMs: number): TargetWaitRule {
  return TARGET_WAIT_RULES.find((r) => elapsedMs < r.until) ?? TARGET_WAIT_RULES[TARGET_WAIT_RULES.length - 1];
}

/** TargetWaitTimers is the timer and clock the wait runs on (the browser's
 * in the page, fake ones in a test). */
export interface TargetWaitTimers {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
  now(): number;
}

/** TargetWaitOptions are a wait's seams. */
export interface TargetWaitOptions<V> {
  /** read re-reads the request. */
  read: () => Promise<V>;
  /** onView receives every view read. */
  onView: (v: V) => void;
  /** waiting says whether a view still waits; the wait ends at the first
   * view that does not. */
  waiting: (v: V) => boolean;
  /** onSlow is told when the wait turns slow (true). */
  onSlow: (slow: boolean) => void;
  timers: TargetWaitTimers;
}

/** startTargetWait begins a wait and returns its stop. Nothing is read
 * before the first delay: the page already holds a view that waits. */
export function startTargetWait<V>(o: TargetWaitOptions<V>): () => void {
  const began = o.timers.now();
  let stopped = false;
  let slow = false;
  let handle: unknown = undefined;
  const schedule = () => {
    if (stopped) return;
    const step = targetWaitStep(o.timers.now() - began);
    if (step.slow !== slow) {
      slow = step.slow;
      o.onSlow(slow);
    }
    handle = o.timers.setTimeout(tick, step.every);
  };
  // A read that throws at once, or a throw in onView or waiting, is a
  // failed read like any other: the chain's one catch tries again.
  const tick = () => {
    Promise.resolve()
      .then(o.read)
      .then((v) => {
        if (stopped) return;
        o.onView(v);
        if (o.waiting(v)) schedule();
        else stopped = true;
      })
      .catch(() => schedule());
  };
  schedule();
  return () => {
    stopped = true;
    o.timers.clearTimeout(handle);
  };
}
