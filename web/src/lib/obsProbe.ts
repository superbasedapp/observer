// obsProbe - the pure half of useObsRoutesUp (L-266 item 1): whether this
// machine's /api/obs routes answer, made sticky so one failed poll never
// removes the AI apps nav group or swaps an AI apps page for the "turn on"
// card.
//
// The probe (GET /api/obs/enabled, every 30 s) has four outcomes. A
// definite answer (enabled, disabled, or the route is not there: a 404 or
// the dashboard's HTML shell) applies at once. A failure (the daemon did
// not answer, a 5xx) is transient: before the probe has ever answered
// enabled it reads as off, as it always did; once it has answered enabled
// the answer stands until OBS_PROBE_FAILURE_LIMIT failures in a row.
//
// Decision logic as data (CLAUDE.md #5): OBS_PROBE_RULES is walked
// top-down, one test per row (obsProbe.test.ts). Pure: no React, no fetch.

/** What one completed probe said. */
export type ObsProbeOutcome = "up" | "disabled" | "not_found" | "failed";

/** The sticky reading. */
export type ObsProbeState = {
  /** The routes answer (true), do not (false), or nothing is known yet. */
  up: boolean | null;
  /** The last definite answer was "enabled": failures are transient. */
  sticky: boolean;
  /** Failed probes in a row. */
  failures: number;
  /** updatedAt of the last success observed (dedupes a success). */
  okAt: number;
  /** The last failure observed (dedupes a failure). */
  err: unknown;
};

/** OBS_PROBE_FAILURE_LIMIT: failures in a row that turn a sticky "up" off. */
export const OBS_PROBE_FAILURE_LIMIT = 3;

/** OBS_PROBE_INITIAL: nothing observed yet. */
export const OBS_PROBE_INITIAL: ObsProbeState = Object.freeze({
  up: null,
  sticky: false,
  failures: 0,
  okAt: 0,
  err: null,
}) as ObsProbeState;

type Change = Pick<ObsProbeState, "up" | "sticky" | "failures">;

/** One row of the table. */
export type ObsProbeRule = {
  name: string;
  when: (s: ObsProbeState, o: ObsProbeOutcome) => boolean;
  next: (s: ObsProbeState) => Change;
};

/** OBS_PROBE_RULES: the ordered table, walked top-down. */
export const OBS_PROBE_RULES: readonly ObsProbeRule[] = [
  { name: "answered enabled", when: (_, o) => o === "up", next: () => ({ up: true, sticky: true, failures: 0 }) },
  { name: "answered disabled", when: (_, o) => o === "disabled", next: () => ({ up: false, sticky: false, failures: 0 }) },
  { name: "the route is not there", when: (_, o) => o === "not_found", next: () => ({ up: false, sticky: false, failures: 0 }) },
  {
    name: "a failure before any enabled answer reads as off",
    when: (s) => !s.sticky,
    next: (s) => ({ up: false, sticky: false, failures: s.failures + 1 }),
  },
  {
    name: "the last failure in a row turns it off",
    when: (s) => s.failures + 1 >= OBS_PROBE_FAILURE_LIMIT,
    next: (s) => ({ up: false, sticky: false, failures: s.failures + 1 }),
  },
  { name: "a transient failure keeps the answer", when: () => true, next: (s) => ({ up: s.up, sticky: true, failures: s.failures + 1 }) },
];

/** obsProbeStep applies one outcome. */
export function obsProbeStep(s: ObsProbeState, o: ObsProbeOutcome): ObsProbeState {
  const rule = OBS_PROBE_RULES.find((r) => r.when(s, o)) ?? OBS_PROBE_RULES[OBS_PROBE_RULES.length - 1];
  return { ...s, ...rule.next(s) };
}

/** classifyObsFailure names a failed probe: a 404 (the route is not
 *  registered, or the component is not installed) or the dashboard's HTML
 *  shell where JSON was expected (an older daemon's fallback) is a definite
 *  "not there"; anything else (no answer, a 5xx) is a transient failure. */
export function classifyObsFailure(err: unknown): ObsProbeOutcome {
  const e = err as { status?: unknown; name?: unknown } | null;
  if (e && e.status === 404) return "not_found";
  if (e && e.name === "SyntaxError") return "not_found";
  return "failed";
}

/** What the probe read shows right now (useApi's state). */
export type ObsProbeRead = {
  data: { enabled?: boolean } | null | undefined;
  error: unknown;
  updatedAt: number;
};

/**
 * obsProbeObserve folds the probe read into the state, once per completed
 * probe: a failure is new when it is a different error object than the
 * last one seen, a success when its updatedAt is newer. Returns `s` itself
 * when there is nothing new, so callers can compare by identity.
 */
export function obsProbeObserve(s: ObsProbeState, r: ObsProbeRead): ObsProbeState {
  if (r.error != null) {
    if (r.error === s.err) return s;
    return { ...obsProbeStep(s, classifyObsFailure(r.error)), err: r.error };
  }
  if (r.data != null && r.updatedAt > s.okAt) {
    return { ...obsProbeStep(s, r.data.enabled === true ? "up" : "disabled"), okAt: r.updatedAt, err: null };
  }
  return s;
}
