import type { RestartStatus } from "./useDaemonRestart";

// restartConfirm: the copy of the daemon-restart question (useDaemonRestart
// asks it through the shared confirmDialog). Pure, so the wording for each
// probe outcome is unit-tested.
//
// The daemon IS the proxy on its port, so the dialog says what a restart
// does to a coding session routed through it, with the live count from GET
// /api/admin/restart. Since L-168 a restart hands the proxy's listening
// socket itself to the new process where the daemon can (listener_handover
// on the same report, Unix): requests in flight finish first (up to 30
// seconds), the port never closes and nothing is taken off the AI tools'
// config, so a routed session does not notice. Where it cannot, the daemon
// takes the proxy routes it wrote off for the restart and puts them back
// once the new process answers (internal/service DecideStopRoutes), and a
// request in flight may drop; the dialog then gives the practical way to
// avoid that (restart between turns). restartCardNote is the same fact in
// one line for Settings > Health's Restart daemon control (v1.49.2 N10).

/** RestartConfirm is what a caller says about its own restart: the dialog's
 *  question and the one line on why (pending config, a new binary). */
export type RestartConfirm = { title: string; lead: string; confirmLabel?: string };

/** UNSAVED_LIVE_PROBES are the live changes a restart drops when they never
 *  reached config, one row each: the status route to read and the line the
 *  dialog shows when the route says the live state is unsaved (UI review
 *  U-27: a policy applied live was lost on the next restart, from any page,
 *  with no warning). Table-driven so another live-only surface is one row. */
export const UNSAVED_LIVE_PROBES: ReadonlyArray<{ path: string; unsaved: (body: unknown) => boolean; line: string }> = [
  {
    path: "/api/obs/admission/status",
    unsaved: (b) => typeof b === "object" && b != null && (b as { live_unsaved?: unknown }).live_unsaved === true,
    line: "The admission policy applied on Policies was not saved, so this restart drops it and the saved policy comes back.",
  },
];

/** probeUnsavedLive reads every UNSAVED_LIVE_PROBES route through get and
 *  returns the lines for the ones that report unsaved live state. A route
 *  that fails (AI Apps off, an older daemon) contributes nothing. */
export async function probeUnsavedLive(get: (path: string) => Promise<unknown>): Promise<string[]> {
  const out: string[] = [];
  for (const p of UNSAVED_LIVE_PROBES) {
    try {
      if (p.unsaved(await get(p.path))) out.push(p.line);
    } catch {
      // Not answering: nothing to warn about from this route.
    }
  }
  return out;
}

/** restartConfirmBody returns the dialog's paragraphs: the caller's lead,
 *  any unsaved live change the restart drops, what a restart does, then the
 *  proxy line for the probe outcome (null when the probe was unavailable:
 *  older daemon, read-only surface). */
export function restartConfirmBody(lead: string, status: RestartStatus | null, unsaved: readonly string[] = []): string[] {
  const respawn = status?.self_restart === "respawn";
  const out = [
    lead,
    ...unsaved,
    respawn
      ? "Observer starts a new copy of itself with the same settings and log, and hands over once that copy serves; if it does not, the running one keeps going. " +
        "This page reconnects on its own, typically within a few seconds."
      : "The daemon shuts down gracefully and starts again in place; this page reconnects on its own when the new process answers, typically within a second.",
  ];
  if (status == null) {
    out.push("An active coding session routed through the observer proxy may drop one in-flight request.");
    return out;
  }
  const n = status.proxy_recent_requests ?? 0;
  if (n === 0) {
    out.push("No proxied requests in the last minute, so no coding session should notice.");
    return out;
  }
  const routing = `A coding session is routing through this daemon right now (${n} request${n === 1 ? "" : "s"} in the last minute).`;
  if (status.listener_handover === true) {
    out.push(
      `${routing} The proxy keeps its port open across the restart: requests in flight finish first (up to 30 seconds), ` +
        "and new ones wait for the new process, so the session should not notice.",
    );
    return out;
  }
  if (respawn) {
    out.push(
      `${routing} The new copy takes the proxy port, then the old one finishes the requests it was serving (up to 30 seconds). ` +
        "The port closes for a moment while it changes hands, so a request sent right then may fail.",
    );
    out.push(
      "To avoid that, restart between turns. The proxy routes Observer wrote come off for that moment and go back on once the new copy answers; " +
        "routes your organization maintains on this machine stay on.",
    );
    return out;
  }
  out.push(`${routing} Restarting may drop a proxied request in flight.`);
  out.push(
    status.listener_handover === false
      ? "To avoid that, restart between turns: the new process answers in about a second. This daemon cannot keep its proxy port open " +
          "across a restart, so the proxy routes it wrote come off until the new process answers and are put back then. " +
          "Routes your organization maintains on this machine stay on, as do all of them when that cannot be read."
      : "To avoid that, restart between turns: the new process answers in about a second.",
  );
  return out;
}

/** restartCardNote is the line beside Settings > Health's Restart daemon
 *  button: what a restart does to the proxy, by whether this daemon hands
 *  its listening socket over (GET /api/admin/restart listener_handover,
 *  L-168). null or no field (the report not read yet, an older daemon, a
 *  remote view) gives the cautious line. */
export function restartCardNote(status: RestartStatus | null): string {
  if (status?.self_restart === "respawn") {
    return "Starts a new copy of Observer and hands over once it serves, in a few seconds. The proxy port closes for a moment, so a proxied request sent right then may fail.";
  }
  if (status?.listener_handover === true) {
    return "Restarts in place in about a second. The proxy keeps its port open: requests in flight finish first, and new ones wait for the new process.";
  }
  if (status?.listener_handover === false) {
    return "Restarts in place in about a second. This daemon cannot keep its proxy port open across a restart, so a proxied request in flight may drop.";
  }
  return "Restarts in place in about a second. A proxied request in flight may drop.";
}
