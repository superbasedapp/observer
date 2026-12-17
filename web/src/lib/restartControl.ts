import type { RestartStatus } from "./useDaemonRestart";

// restartControl: the pure half of the dashboard frame's Restart control
// (operator ruling L-495, 2026-12-15: "a general app restart button
// available clearly"). The control sits in the top bar on every page (and in
// the navigation drawer on a phone) and asks the same daemon restart as
// Settings > Health's Restart daemon (POST /api/admin/restart). It never
// offers a restart that would fail: where this dashboard cannot restart the
// daemon it says why and names the command to run on the machine.
//
// The rules are one ordered table (CLAUDE.md rule 5), first match wins, one
// test case per row (restartControl.test.ts).

/** RestartControlInput is what the control knows. */
export type RestartControlInput = {
  /** The page is served to a remote-paired device (lib/remote.ts). The
   *  restart route is owner-local, so it is never read or posted there. */
  remote: boolean;
  /** GET /api/admin/restart, null until read (or when it failed). */
  status: RestartStatus | null;
  /** A saved setting waits for a restart (lib/restartPending.ts). */
  pending: boolean;
  /** A restart is in flight (the reconnect overlay shows). */
  restarting: boolean;
};

/** RestartControlKind is the control's state. */
export type RestartControlKind = "ready" | "needed" | "restarting" | "unavailable";

/** RestartControlView is what the control shows. */
export type RestartControlView = {
  kind: RestartControlKind;
  /** The visible label. */
  label: string;
  /** The tooltip and the accessible description. */
  hint: string;
  /** Why the restart cannot run here (unavailable only). */
  reason?: string;
  /** The command to run on the machine instead (unavailable only). */
  command?: string;
};

/** RESTART_COMMAND is the one command that restarts the daemon on the
 *  machine, however it was started (cmd/observer restart.go). */
export const RESTART_COMMAND = "observer restart";

/** REMOTE_RESTART_REASON is why a remote view offers no restart. */
export const REMOTE_RESTART_REASON =
  "This dashboard is open from another device, and restarting Observer is done on the machine itself.";

type Rule = {
  name: string;
  match: (in_: RestartControlInput) => boolean;
  view: (in_: RestartControlInput) => RestartControlView;
};

/** RESTART_CONTROL_RULES decide the control, top-down. */
export const RESTART_CONTROL_RULES: readonly Rule[] = [
  {
    name: "restarting",
    match: (i) => i.restarting,
    view: () => ({ kind: "restarting", label: "Restarting", hint: "Observer is restarting. This page reconnects on its own." }),
  },
  {
    name: "remote view",
    match: (i) => i.remote,
    view: () => ({
      kind: "unavailable",
      label: "Restart",
      hint: `Restart Observer on the machine: ${RESTART_COMMAND}`,
      reason: REMOTE_RESTART_REASON,
      command: RESTART_COMMAND,
    }),
  },
  {
    name: "this dashboard cannot restart the daemon",
    match: (i) => i.status?.available === false,
    view: (i) => {
      const command = i.status?.unavailable_command || RESTART_COMMAND;
      return {
        kind: "unavailable",
        label: i.pending ? "Restart needed" : "Restart",
        hint: `Restart Observer on the machine: ${command}`,
        reason: i.status?.unavailable_reason || "This dashboard cannot restart Observer.",
        command,
      };
    },
  },
  {
    name: "a saved setting needs a restart",
    match: (i) => i.pending,
    view: () => ({
      kind: "needed",
      label: "Restart needed",
      hint: "A setting you saved applies when Observer restarts. Restart now.",
    }),
  },
  {
    name: "ready",
    match: () => true,
    view: (i) => ({ kind: "ready", label: "Restart", hint: restartHint(i.status) }),
  },
];

/** restartControlView walks RESTART_CONTROL_RULES. */
export function restartControlView(in_: RestartControlInput): RestartControlView {
  for (const r of RESTART_CONTROL_RULES) {
    if (r.match(in_)) return r.view(in_);
  }
  // Unreachable: the last row matches everything.
  return { kind: "ready", label: "Restart", hint: restartHint(in_.status) };
}

/** restartHint is the ready control's tooltip: what a restart does to the
 *  AI sessions routed through the proxy, by how this daemon restarts. */
export function restartHint(status: RestartStatus | null): string {
  if (status?.listener_handover === true) {
    return "Restart Observer. AI sessions routed through its proxy stay connected.";
  }
  if (status?.self_restart === "respawn") {
    return "Restart Observer. It starts a new copy and hands over once that one serves; the proxy port closes for a moment.";
  }
  return "Restart Observer. It is back in about a second.";
}

/** restartFailureSince returns the reason of a restart the daemon reports
 *  did not take, recorded at or after sinceMs (less a second for clock
 *  rounding), or null. The daemon kept running in that case, so the
 *  reconnect overlay stops and says why (L-495). */
export function restartFailureSince(status: RestartStatus | null, sinceMs: number): string | null {
  const f = status?.last_restart_failure;
  if (!f?.reason) return null;
  const at = Date.parse(f.at);
  if (!Number.isFinite(at) || at < sinceMs - 1000) return null;
  return f.reason;
}

/** restartRefusalText is a restart this dashboard does not run, in one plain
 *  sentence: why, and the command to run on the machine instead. */
export function restartRefusalText(reason: string | undefined, command: string | undefined): string {
  const r = (reason ?? "").trim() || "This dashboard cannot restart Observer.";
  const s = r.charAt(0).toUpperCase() + r.slice(1);
  return `${/[.!?]$/.test(s) ? s : `${s}.`} Run ${command || RESTART_COMMAND} on the machine.`;
}

/** restartBodyText reads a refused restart's response body into plain
 *  words: the daemon's 501 refusal ({error, command}) as restartRefusalText,
 *  another {error} or {detail} as it is. null when the body names no reason
 *  (the caller words it), so no raw API line reaches the page. */
export function restartBodyText(body: string): string | null {
  let j: { error?: unknown; detail?: unknown; command?: unknown };
  try {
    j = JSON.parse(body) as typeof j;
  } catch {
    return null;
  }
  if (j == null || typeof j !== "object") return null;
  const why = typeof j.detail === "string" && j.detail ? j.detail : typeof j.error === "string" ? j.error : "";
  if (!why) return null;
  return typeof j.command === "string" && j.command ? restartRefusalText(why, j.command) : why;
}

/** RESTART_REQUEST_EVENT asks the frame's Restart control to run its click
 *  (the command palette's "Restart Observer"), so one control owns the
 *  question, the overlay and the explanation. */
export const RESTART_REQUEST_EVENT = "observer:restart-request";

/** requestRestart fires RESTART_REQUEST_EVENT. */
export function requestRestart(): void {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new CustomEvent(RESTART_REQUEST_EVENT));
}
