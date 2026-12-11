// launchStatus.ts holds the terminal status vocabulary and its two pure
// helpers, split out of components/LaunchTerminal.tsx (lane MP-REL2, T-687)
// so a surface that only needs to NAME a status (the dock in main.tsx, the
// workspace grid) does not import the terminal module itself. That import is
// what kept the xterm chunks in the minimal distro's bundle: LaunchTerminal is
// now reached only through LAUNCH_TERMINAL in lib/components.gen.ts, which is
// null in a distro that does not compile the terminals component.
// LaunchTerminal re-exports everything here, so existing importers compile
// unchanged.

export type Status =
  | "connecting"
  | "open"
  | "reconnecting"
  | "exited"
  | "error";

// PolicyStopInfo is the additive explanation the daemon attaches to a
// terminal's exit event when an org-managed node's OWN node-intervention
// loop stopped this PTY's child (server: internal/intelligence/dashboard
// policystop.go, over the guard_events process_control audit trail). It
// rides the {"t":"exit",…} control frame and GET
// /api/terminal/<handle>/status's `policy_stop` field verbatim, undefined
// means "nothing to show", never a guess.
export type PolicyStopInfo = {
  rule_id: string;
  decision: string;
  reason: string;
  at: string;
};

// policyStopMessage renders the honest, decision-aware sentence a UI surface
// should show, mirrors the server's PolicyStop.DisplayMessage so the
// wording matches regardless of which surface (terminal modal, dock pill,
// status API consumer) renders it. "terminated"/"killed" mean the daemon
// actually stopped the process; any other decision (e.g.
// "policy_unavailable") means the policy check itself failed, so the copy
// must not claim the process was stopped.
export function policyStopMessage(info: PolicyStopInfo): string {
  const stopped = info.decision === "terminated" || info.decision === "killed";
  if (stopped) {
    let msg = "Stopped by organization policy";
    if (info.rule_id) msg += ` (${info.rule_id})`;
    if (info.reason) msg += `: ${info.reason}`;
    return msg;
  }
  let msg = "Organization policy check failed; process was not stopped by the daemon";
  if (info.reason) msg += `: ${info.reason}`;
  return msg;
}

// isLiveStatus is the single predicate for "is this token still live?", i.e.
// its project can still be browsed and it can still be docked/paste-targeted. A
// policy-rejected/errored socket ("error") is just as dead as an "exited" one
// (P2-3): both must gate the project panel off, close an open panel, and revoke
// the paste writer. Undefined/"connecting" count as live (optimistic, matching
// the pre-existing disabled-gate semantics).
//
// "reconnecting" is LIVE by construction (2026-07-25, mobile terminal-continuity
// arc): the PTY is a server-side object that outlives its viewers: the manager
// removes a viewer WITHOUT killing the process, so a dropped websocket says
// nothing at all about the session. Treating a transport drop as death is what
// made a phone returning from its mail app find every terminal tombstoned.
export function isLiveStatus(s: Status | undefined): boolean {
  return s !== "exited" && s !== "error";
}

// AgentExit is the slice of one agent-status stream row (GET
// /ws/terminal/status, components/useTerminalStatuses) the dock folds in.
export type AgentExit = { status: string; confidence: string };

/** One row of GET /api/launch/sessions, as foldSessionExit reads it. */
export type LaunchSessionRow = { token: string; exited?: boolean };

// foldSessionExit makes a setup terminal's tile (a guided install, a sandbox
// setup step) follow its process's end. A setup PTY is not an agent run, so
// the status stream foldAgentExits reads never names it, and its own socket
// can keep reading live after the command exited; the daemon's session list
// says exited (or no longer lists the token once it is reaped). The resume
// of the New Terminal dialog waits on exactly that status. sessions null (the
// list could not be read) changes nothing. Returns prev itself when nothing
// changes.
export function foldSessionExit(
  prev: Record<string, Status>,
  token: string,
  sessions: readonly LaunchSessionRow[] | null,
): Record<string, Status> {
  if (!sessions) return prev;
  const cur = prev[token];
  if (cur === "exited" || cur === "error") return prev;
  const row = sessions.find((s) => s.token === token);
  if (row && !row.exited) return prev;
  return { ...prev, [token]: "exited" };
}

// installResume is the draft the New Terminal dialog reopens with once the
// setup terminal a resume waits on has ended (D-6): the same draft, so the
// dialog comes back on the same row and reads a fresh plan for it. While
// that terminal still reads live, or nothing waits, it is null.
export function installResume<D>(
  pending: { token: string; draft: D } | null,
  statuses: Record<string, Status>,
): D | null {
  if (!pending) return null;
  const status = statuses[pending.token];
  if (status !== "exited" && status !== "error") return null;
  return pending.draft;
}

// closeReapsSession says whether closing a dock pill also ends its process.
// It does, except for a guided install that is still running and that the
// dialog waits on: closing that pill only hides it (fresh-machine run
// 2026-12-02: closing the installer's pill killed the vendor install half
// done, leaving an empty ~/.opencode/bin). The install finishes in the
// daemon and the dialog comes back when it ends; pressing Install again
// while it runs opens the same install (one install terminal per tool).
export function closeReapsSession(token: string, pendingToken: string | undefined, status: Status | undefined): boolean {
  if (token !== pendingToken) return true;
  return !(status === "open" || status === "connecting" || status === "reconnecting");
}

// CloseWords are what a dock pill's close button says (S4, v1.49.1 round 2):
// its tooltip and label, whether a click arms first, and the armed note.
export type CloseWords = { tip: string; confirm: boolean; note?: string };

// closeWords picks a pill's close words. A guided install still running that
// the dialog waits on is only hidden (closeReapsSession), so its button says
// the install keeps running in the background and needs no "Stop?" arming;
// any other live pill ends its process, and says so.
export function closeWords(tool: string, status: Status | undefined, hideOnly: boolean): CloseWords {
  if (hideOnly) {
    return { tip: "Hide: the install keeps running in the background, and New Terminal comes back when it ends", confirm: false };
  }
  const st = status ?? "connecting";
  return {
    tip: st === "open" ? "Stop the running process and close" : "Close",
    confirm: st === "open" || st === "connecting",
    note: `Ends the running ${tool} process.`,
  };
}

// foldAgentExits makes a dock tile follow its run's end at once (R-183):
// the daemon's status stream reports a run "exited" (trusted, from the
// process itself) as soon as the child ends, while the tile's own socket
// may still read live (a tool that exits within a second of launch kept
// its tile LIVE for about a minute until clicked). For each dock token whose
// stream row is a trusted exit, a live transport status becomes "exited";
// "exited" and "error" are kept. Returns prev itself when nothing changes,
// so a state setter can call it on every update without a render loop.
export function foldAgentExits(
  prev: Record<string, Status>,
  tokens: readonly string[],
  agent: Record<string, AgentExit | undefined>,
): Record<string, Status> {
  let next = prev;
  for (const token of tokens) {
    const a = agent[token];
    if (!a || a.status !== "exited" || a.confidence !== "trusted") continue;
    const cur = prev[token];
    if (cur === "exited" || cur === "error") continue;
    if (next === prev) next = { ...prev };
    next[token] = "exited";
  }
  return next;
}
