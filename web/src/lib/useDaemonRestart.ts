import { useEffect, useRef, useState } from "react";
import { ApiError, fetchJSON } from "@/lib/api";
import type { StatusSnapshot } from "@/lib/types";
import { confirmDialog } from "@shared/primitives/confirmDialogModel";
import { probeUnsavedLive, restartConfirmBody, type RestartConfirm } from "@/lib/restartConfirm";
import { isNewProcess, waitForNewProcess } from "@/lib/restartReconnect";
import {
  RESTART_COMMAND,
  restartBodyText,
  restartControlView,
  restartFailureSince,
  restartRefusalText,
  type RestartControlView,
} from "@/lib/restartControl";
import { isRemoteView } from "@/lib/remote";
import { writeClipboard } from "@/lib/clipboard";

// useDaemonRestart owns the on-demand daemon-restart flow shared by the
// RestartPendingBanner and the Settings → Health control: POST
// /api/admin/restart (the daemon runs its graceful shutdown + self re-exec),
// then poll /api/status until the NEW process answers and reload into it. The
// poll is its own loop (restartReconnect.ts, UI review U-22), not the shared
// query cache: every attempt has a timeout and every failure is retried on a
// bounded backoff, so the overlay cannot outlive the old process. The new
// process is told apart by its started_at differing from the one read just
// before the restart (or, with no earlier read, being later than the click). The backend returns 501 when RestartFunc is
// nil (standalone `observer dashboard`, not `observer start`) — surfaced as
// `error` so callers can render honest copy.
//
// Proxy-route honesty (dashboard-config-management plan §3.3 item 3): before
// the confirm dialog (the shared confirmDialog), GET /api/admin/restart
// reports how many proxied API turns landed in the last minute and whether
// the restart hands the proxy's listening socket over (L-168). The daemon IS
// the proxy on its port; the dialog says, with the number, whether a routed
// session notices (restartConfirm.ts).
//
// Live sandboxed runs (sandbox plan v2 section 5.5, SBX-UPD-1): a restart
// with a live sandboxed run answers 409 live_sandboxed_runs with the runs.
// The hook announces them on LIVE_RUNS_EVENT, and the banner (mounted on
// every page) opens LiveSandboxRunsDialog, whose two answers come back
// through answerLiveRuns. The GET report also carries a pending restart and
// a deferred update's question; both fields are absent with no live run.
export type LiveSandboxRun = {
  run_id: string;
  tool: string;
  backend: string;
  age_seconds: number;
  native_resume: boolean;
};

export type RestartStatus = {
  available: boolean;
  proxy_port?: number;
  proxy_recent_requests?: number;
  window_s?: number;
  /** Whether the restart hands the proxy's listening socket to the new
   *  process (L-168); absent on an older daemon. */
  listener_handover?: boolean;
  invocation_digest?: string;
  live_sandboxed_runs?: LiveSandboxRun[];
  live_run_update_policy?: string;
  restart_pending?: boolean;
  restart_pending_since?: string;
  update_deferred_live_sandbox?: boolean;
  update_question?: boolean;
  update_pending?: boolean;
  /** How this daemon restarts itself (L-495): "in_place" (it re-executes
   *  itself, Linux and macOS), "respawn" (it starts a second daemon and
   *  hands over once that one serves, native Windows) or "" (it cannot).
   *  Absent on an older daemon. */
  self_restart?: "in_place" | "respawn" | "";
  /** Why this dashboard cannot restart the daemon (with available false):
   *  the standalone `observer dashboard`, or a refusal of this daemon. */
  unavailable_reason?: string;
  /** The command to run on the machine instead. */
  unavailable_command?: string;
  /** The last restart the daemon started that did not take: the daemon
   *  kept running (a respawned daemon that never served). */
  last_restart_failure?: { at: string; reason: string };
};

// The restart route's live-run answers (dashapi.LiveRuns*).
export type LiveRunsAnswer = "end" | "when_finished" | "cancel" | "end_only" | "apply_when_finished";

// LIVE_RUNS_EVENT carries the runs of a refused restart to the dialog host.
export const LIVE_RUNS_EVENT = "observer:live-sandboxed-runs";

// liveRunsFromError returns the runs of a 409 live_sandboxed_runs refusal,
// or null for any other error.
export function liveRunsFromError(e: unknown): LiveSandboxRun[] | null {
  if (!(e instanceof ApiError) || e.status !== 409) return null;
  try {
    const body = JSON.parse(e.body) as { error?: string; runs?: LiveSandboxRun[] };
    return body.error === "live_sandboxed_runs" && Array.isArray(body.runs) ? body.runs : null;
  } catch {
    return null;
  }
}

// restartFailureText is a failed restart request in plain words: the
// daemon's reason (and, for a restart it refuses, the command to run on the
// machine), never the raw "api 501 ..." line.
function restartFailureText(e: unknown, fallback: string): string {
  if (e instanceof ApiError) return restartBodyText(e.body) ?? `${fallback} (the daemon answered ${e.status})`;
  return e instanceof Error && e.message ? e.message : fallback;
}

/** explainRestartUnavailable says why this dashboard runs no restart and
 *  names the command to run on the machine; its confirm copies the command.
 *  The frame's Restart control and every other restart button share it. */
export async function explainRestartUnavailable(view: RestartControlView): Promise<void> {
  const command = view.command ?? RESTART_COMMAND;
  const copy = await confirmDialog({
    title: "Restart Observer on the machine",
    body: [view.reason, `Run this in a terminal on the machine: ${command}`],
    confirmLabel: "Copy command",
    cancelLabel: "Close",
    tone: "primary",
  });
  if (copy) await writeClipboard(command);
}

// postLiveRunsAnswer sends one answer to the restart route.
export function postLiveRunsAnswer(answer: LiveRunsAnswer) {
  return fetchJSON<Record<string, unknown>>("/api/admin/restart", undefined, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ live_runs: answer }),
  });
}

export function useDaemonRestart() {
  const [restarting, setRestarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const restartAtRef = useRef<number>(0);
  // The running process's started_at, read just before the restart.
  const beforeRef = useRef<string | null>(null);

  // While a restart is in flight, wait for the new process and reload into it.
  // A restart the daemon reports did not take (a respawned daemon that never
  // served, L-495) ends the wait: the old daemon kept running, so the overlay
  // goes and the reason shows.
  useEffect(() => {
    if (!restarting) return;
    const ac = new AbortController();
    void waitForNewProcess((startedAt) => isNewProcess(startedAt, beforeRef.current, restartAtRef.current), {
      signal: ac.signal,
      sleep: (ms) => new Promise((resolve) => window.setTimeout(resolve, ms)),
      probe: async (signal) => {
        const st = await fetchJSON<StatusSnapshot>("/api/status", undefined, { signal, cache: "no-store" });
        if (st.started_at && !isNewProcess(st.started_at, beforeRef.current, restartAtRef.current)) {
          // The old process still answers: did its restart fail?
          try {
            const rs = await fetchJSON<RestartStatus>("/api/admin/restart", undefined, { signal, cache: "no-store" });
            const failed = restartFailureSince(rs, restartAtRef.current);
            if (failed) {
              ac.abort();
              setError(`The restart did not take, and Observer kept running: ${failed}`);
              setRestarting(false);
            }
          } catch {
            // No report: keep waiting.
          }
        }
        return st;
      },
    }).then((ok) => {
      if (ok) window.location.reload();
    });
    return () => ac.abort();
  }, [restarting]);

  // markStart records what the reconnect wait compares against: the click
  // time and, when the daemon answers, its current started_at.
  async function markStart() {
    restartAtRef.current = Date.now();
    beforeRef.current = null;
    try {
      const st = await fetchJSON<StatusSnapshot>("/api/status", undefined, { cache: "no-store" });
      beforeRef.current = st.started_at ?? null;
    } catch {
      // No status read: fall back to the click time.
    }
  }

  // restart optionally asks first (the shared confirmDialog, never a native
  // window.confirm); returns nothing - observe `restarting`/`error`. The
  // dialog's proxy line comes from the live-traffic probe (restartConfirm.ts).
  //
  // It first walks the same gate as the frame's Restart control and Settings
  // > Health (lib/restartControl.ts, L-495): a restart this dashboard does
  // not run (a remote view, or one the daemon's report says it refuses) is
  // never posted; the reason and the command to run on the machine show
  // instead, in the dialog and in `error`.
  async function restart(confirm?: RestartConfirm) {
    const remote = isRemoteView();
    let st: RestartStatus | null = null;
    if (!remote) {
      try {
        st = await fetchJSON<RestartStatus>("/api/admin/restart");
      } catch {
        // Status probe unavailable (older daemon, read-only surface): fall
        // back to the generic warning rather than blocking the restart; a
        // refusal of the POST below still reads as plain words.
      }
    }
    const gate = restartControlView({ remote, status: st, pending: false, restarting: false });
    if (gate.kind === "unavailable") {
      setError(restartRefusalText(gate.reason, gate.command));
      void explainRestartUnavailable(gate);
      return;
    }
    if (confirm) {
      if (st?.live_sandboxed_runs && st.live_sandboxed_runs.length > 0) {
        // The live-run question replaces the plain confirm.
        window.dispatchEvent(new CustomEvent(LIVE_RUNS_EVENT, { detail: st.live_sandboxed_runs }));
        return;
      }
      // What a restart would drop (U-27): an admission policy applied live
      // that never reached config.
      const unsaved = await probeUnsavedLive((path) => fetchJSON<unknown>(path));
      const ok = await confirmDialog({
        title: confirm.title,
        body: restartConfirmBody(confirm.lead, st, unsaved),
        confirmLabel: confirm.confirmLabel ?? "Restart daemon",
        tone: "danger",
      });
      if (!ok) return;
    }
    setError(null);
    await markStart();
    try {
      await fetchJSON("/api/admin/restart", undefined, { method: "POST" });
      setRestarting(true);
    } catch (e) {
      const runs = liveRunsFromError(e);
      if (runs) {
        // Live sandboxed runs: ask, never end them silently.
        window.dispatchEvent(new CustomEvent(LIVE_RUNS_EVENT, { detail: runs }));
        return;
      }
      setError(restartFailureText(e, "The restart did not start"));
    }
  }

  // answerLiveRuns sends the dialog's answer. "end" restarts (the reconnect
  // overlay follows); the others leave the daemon running. It returns
  // whether the answer was accepted, with `error` set when not.
  async function answerLiveRuns(answer: LiveRunsAnswer): Promise<boolean> {
    setError(null);
    if (answer === "end") await markStart();
    try {
      await postLiveRunsAnswer(answer);
      if (answer === "end") setRestarting(true);
      return true;
    } catch (e) {
      setError(restartFailureText(e, "The answer was not accepted"));
      return false;
    }
  }

  return { restarting, error, restart, answerLiveRuns };
}
