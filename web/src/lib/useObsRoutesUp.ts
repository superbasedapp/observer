import { useEffect, useSyncExternalStore } from "react";
import { useApi } from "./useApi";
import { APPS_NAV_IDS } from "./nav";
import { isRouteConcealed } from "./concealedRoutes";
import { isRouteInactive } from "./componentState";
import { OBS_PROBE_INITIAL, obsProbeObserve, type ObsProbeRead, type ObsProbeState } from "./obsProbe";

// useObsRoutesUp - whether this machine's /api/obs routes answer (app
// observability is on and the daemon has loaded it): GET /api/obs/enabled is
// registered only then. Shared by the nav (the Your apps group), the /apps*
// route guard and the Your apps pages' gate (Plane A lane B5).
//
// The reading is sticky (L-266 item 1, lib/obsProbe.ts): once the probe has
// answered enabled, one failed poll (a daemon restart, a slow answer) no
// longer removes the AI apps group or swaps a page for the "turn on" card.
// It turns off on a definite answer (disabled, a 404) or after
// OBS_PROBE_FAILURE_LIMIT failures in a row. The state is one per tab
// (module level), so every reader agrees and a page mounted later starts
// from what the nav already knows.

const PROBE_PATH = "/api/obs/enabled";

let probeState: ObsProbeState = OBS_PROBE_INITIAL;
const listeners = new Set<() => void>();

function subscribe(fn: () => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function snapshot(): ObsProbeState {
  return probeState;
}

/** observeObsProbe folds one probe read into the shared state: what each
 *  reader's effect does after a render. Idempotent: every reader observes
 *  the same read, and only the first one changes anything. Exported for the
 *  component tests, which render on the server where effects do not run. */
export function observeObsProbe(r: ObsProbeRead): void {
  const next = obsProbeObserve(probeState, r);
  if (next === probeState) return;
  probeState = next;
  for (const fn of listeners) fn();
}

/** resetObsProbeForTest puts the shared state back to nothing observed. */
export function resetObsProbeForTest(): void {
  probeState = OBS_PROBE_INITIAL;
}

/** useObsRoutesUp: true when the routes answer, false when they do not (a
 *  definite answer, a failure before any enabled answer, the failure limit
 *  reached, or a probe this machine does not send because the obs component
 *  is not active), null while nothing is known. */
export function useObsRoutesUp(): boolean | null {
  // retainErrorOnRefresh: each failed probe stays visible as its own error
  // object until the next one lands, so obsProbeObserve counts it once.
  const probe = useApi<{ enabled?: boolean }>(PROBE_PATH, undefined, [], {
    refreshMs: 30_000,
    retainErrorOnRefresh: true,
  });
  const shared = useSyncExternalStore(subscribe, snapshot, snapshot);
  const read: ObsProbeRead = { data: probe.data, error: probe.error, updatedAt: probe.updatedAt };
  // The render reads the state with this read folded in (pure), so a reader
  // never paints the stale answer for a frame; the effect commits it.
  const view = obsProbeObserve(shared, read);
  useEffect(() => {
    observeObsProbe({ data: probe.data, error: probe.error, updatedAt: probe.updatedAt });
  }, [probe.data, probe.error, probe.updatedAt]);
  // A probe this machine does not send is a definite "no" (FB-LOCAL FBL-1):
  // the obs component is off by default in the developer and full
  // editions, and until AI Apps is turned on /api/components/state lists
  // the probe in inactive_routes, so useApi never sends it. Reading that as
  // "unknown" kept the /apps guard on its spinner forever; read as "the
  // routes do not answer", the guard shows the first-run page with Turn on.
  // A concealed probe is decided the same way: the probe is SectionNone
  // (cmd/observer/obs_wire.go obsRouteSections), so governance does not
  // conceal it, and an organization that hides AI Apps is caught by the
  // guard's managed rule, which sits above the first-run rule.
  if (isRouteConcealed(PROBE_PATH) || isRouteInactive(PROBE_PATH)) return false;
  return view.up;
}

/** useAppsNavHidden lists the Your apps nav ids to leave out: all of them
 *  until the routes answer (a slow probe keeps them out rather than flash
 *  pages that would show the first-run card). */
export function useAppsNavHidden(): readonly string[] {
  return useObsRoutesUp() === true ? [] : APPS_NAV_IDS;
}
