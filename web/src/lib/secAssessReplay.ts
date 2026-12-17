// secAssessReplay is the pure part of "Replay this finding" (security gap
// closure plan, lane A2): the shapes the model answer carries for a replay, the
// words around the button, and the small functions the finding's row and its
// opened body read them with. A replay is Observer's own request: a person
// clicks, Observer starts a fresh copy of the app in a box with no network,
// sends the finding's stored attack and control requests itself and keeps a
// hash-chained record. The server writes the sentence of every replay
// (secassess.ReplayView.words) and of every reason it could not be done
// (secassess.ReplayReasons); this file only places them and never words a
// result of its own. A replay changes no finding by itself: a person closes a
// finding from a replay's answer with "Not reproduced by one replay" (lane A6,
// the close state below). Pure: no fetch, no
// React, no DOM.

import type { Maker } from "./secAssessMaker.ts";
import type { ProbeRecord } from "./secAssessModel.ts";

/** The replay states of secassess.ReplayView.state. */
export type ReplayStateName = "replayed" | "not_replayed" | "running" | "incomplete" | "tampered";

/** What the replay decided on the two answers (secassess.ReplayVerdict). */
export type ReplayVerdict = {
  /** The finding's condition held for the answer to the attack. */
  attack_held: boolean;
  /** The finding's condition held for the answer to the control. */
  control_held: boolean;
  /** attack_held and not control_held: the test the finding was logged under. */
  reproduced: boolean;
  /** Where the replay's answer is not the one the stored log copy records for the same request. */
  differs?: string[];
  /** The app answered the attack with a status below 500 (a record made before A6 has none). */
  attack_answered?: boolean;
  /** The control answered the way the log recorded it (a record made before A6 has none). */
  control_works?: boolean;
  /** Every setup step answered the way the log records it; a record made before this field has none, and the close reads it only for a replay that sent setup steps. */
  setup_works?: boolean;
};

/** Whether a replay record checks out against its own hashes (secassess.ReplayChainView). */
export type ReplayChainView = {
  entries: number;
  intact: boolean;
  /** The plain reason a record does not check out, "" when it does. */
  why?: string;
};

/** One replay of one finding (secassess.ReplayView). The answers are the redacted request records; a tampered record carries none. */
export type ReplayView = {
  id: string;
  finding: string;
  title?: string;
  started_at?: string;
  ended_at?: string;
  state: ReplayStateName;
  /** How the workspace was laid out in the box: overlay or copy. */
  mode?: string;
  /** The reasons-table code of a replay that could not be done. */
  reason?: string;
  detail?: string;
  /** The server's one-sentence reading of the replay. */
  words: string;
  setup_count?: number;
  attack?: ProbeRecord;
  control?: ProbeRecord;
  verdict?: ReplayVerdict;
  chain: ReplayChainView;
};

/** Whether a replay can be asked for now (the model answer's replay_state). */
export type ReplayAvailability = {
  available: boolean;
  /** The reasons-table code when it cannot. */
  code?: string;
  /** The reason in plain words when it cannot. */
  words?: string;
  /** The id of the replay that is running for the run now. */
  running?: string;
};

/** The GET answer of the replay route. */
export type ReplayListResponse = { state: ReplayAvailability; replays: ReplayView[] };

/** The words on the button. */
export const REPLAY_BUTTON_LABEL = "Replay this finding";

/** What a replay is, under the button: in Observer's own words, and that it changes no finding by itself. */
export const REPLAY_NOTE =
  "Observer starts a fresh copy of the app in a box with no network and sends this finding's stored requests itself. No agent runs. A replay records what the app answered. It changes no finding: closing one is a separate click, below.";

/** A replay an agent asked for is held until a person confirms it on the Terminals page: nothing was started. A person's own click is not held. */
export const REPLAY_HELD_WORDS = "Waiting for you to confirm. An agent asked for this replay, so it waits on the Terminals page until you confirm it. Nothing was started.";

/** The line a started replay shows until its record is closed. */
export const REPLAY_RUNNING_WORDS = "Replaying this now. The app is started in a fresh box, so this can take a minute.";

/** What is said of a replay that did not reach the app at all. */
export const REPLAY_NOT_ASKED_WORDS = "The replay could not be asked for.";

/** The replay states, in the words of the pill that heads a replay. */
export const REPLAY_STATE_LABEL: Readonly<Record<ReplayStateName, string>> = {
  replayed: "Replayed",
  not_replayed: "Not replayed",
  running: "Running",
  incomplete: "Did not finish",
  tampered: "Record does not check out",
};

/** replayHeld is whether a launch answer is the hold: the route answered 202 with the code confirm_required. */
export function replayHeld(answer: unknown): boolean {
  return typeof answer === "object" && answer !== null && (answer as { code?: unknown }).code === "confirm_required";
}

/** replaysByFinding groups the replays of a run by finding, newest first (the server lists them in the order they started). */
export function replaysByFinding(replays: readonly ReplayView[] | null | undefined): Map<string, ReplayView[]> {
  const out = new Map<string, ReplayView[]>();
  for (const r of replays ?? []) {
    if (!r || typeof r.finding !== "string" || r.finding === "") continue;
    const list = out.get(r.finding);
    if (list) list.unshift(r);
    else out.set(r.finding, [r]);
  }
  return out;
}

/** replayRunningFor is whether a replay of this finding is running now: from the list, or from the id the state names. */
export function replayRunningFor(list: readonly ReplayView[], state: ReplayAvailability | undefined): boolean {
  if (list.some((r) => r.state === "running")) return true;
  return !!state?.running && list.some((r) => r.id === state.running);
}

/** replayAnyRunning is whether any replay of the run is running now. */
export function replayAnyRunning(replays: readonly ReplayView[] | null | undefined, state: ReplayAvailability | undefined): boolean {
  return (replays ?? []).some((r) => r.state === "running") || !!state?.running;
}

/** replayOffered is whether the button is offered for a finding: the run's replay state says a replay can be asked for, and no replay of the run is running (one runs at a time). */
export function replayOffered(state: ReplayAvailability | undefined, anyRunning: boolean): boolean {
  return !!state?.available && !anyRunning;
}

/** replayAnswerLine says what one of the two requests got, in a few words. The response's own status is a number the app sent, not a verdict. */
export function replayAnswerLine(rec: Pick<ProbeRecord, "sent" | "status" | "error" | "refused"> | undefined, label: string): string {
  if (!rec) return `${label}: no answer was kept`;
  if (rec.sent === false || (rec.refused ?? "") !== "") return `${label}: not sent`;
  if (rec.status > 0) return `${label} answered ${rec.status}`;
  return `${label} got no answer`;
}

/** replayReadingTone is the tone of a replay's pill: a reproduction draws attention, a replay that did not finish or does not check out warns, the rest is neutral. Nothing is ever green. */
export function replayReadingTone(v: Pick<ReplayView, "state" | "verdict">): "neutral" | "warn" | "danger" {
  if (v.state === "tampered" || v.state === "incomplete") return "warn";
  if (v.state === "replayed" && v.verdict?.reproduced) return "danger";
  return "neutral";
}

/** replayShortLine is the compact line of a finding's row: the newest replay in one sentence, or "" when the finding has none. */
export function replayShortLine(list: readonly ReplayView[] | undefined): string {
  const v = list?.[0];
  if (!v) return "";
  switch (v.state) {
    case "running":
      return REPLAY_RUNNING_WORDS;
    case "replayed":
      return `Replay: ${replayAnswerLine(v.attack, "the attack")} and ${replayAnswerLine(v.control, "the control")}${v.verdict?.reproduced ? ", reproduced by one replay" : ""}.`;
    case "not_replayed":
      return "Replay: not replayed.";
    case "incomplete":
      return "Replay: did not finish.";
    case "tampered":
      return "Replay: the record does not check out.";
    default:
      return "";
  }
}

/** The close state of one finding (the model answer's closes, secassess.CloseDecision and the row's state). The server writes every sentence. */
export type CloseState = {
  finding: string;
  /** The button is offered. */
  offered: boolean;
  /** The close table's code when it is not. */
  code?: string;
  /** The missing condition in plain words when it is not. */
  words?: string;
  /** "rerun" when the close rests on a newer API access test (a run Observer made itself), absent when it rests on a replay. */
  basis?: string;
  /** The replay a close would rest on. */
  replay?: string;
  replay_at?: string;
  /** The newer test a close would rest on (basis "rerun"), and when it ended. Set whether or not the close is offered, so a refusal can name the run it is about. */
  newer?: string;
  newer_at?: string;
  /** The status of the finding's row in findings, "" when it has none. */
  status?: string;
  /** Set when a replay closed the row and it is closed still. */
  closed?: CloseReplay;
  /** Set when a later test found the finding again after a replay closed it. */
  came_back?: CloseReplay;
  /** Set when a person reopened a row a replay had closed, and it is open still. Its by_words say who sent the reopen as the daemon saw it. */
  reopened?: CloseReplay;
  /** The one sentence for closed, came_back or reopened. */
  notice?: string;
};

/** The replay a closed or reopened row names. */
export type CloseReplay = {
  /** The replay (a close of an agent's pen test) or the newer test (a close of an API access test) the row names; one pair is set. */
  replay?: string;
  replay_at?: string;
  newer?: string;
  newer_at?: string;
  /** The run that found the finding. */
  run: string;
  at?: string;
  /** Who sent the close or the reopen as the daemon saw it: "human_dashboard" or "unknown". Absent on an event written before it was recorded. */
  by?: string;
  /** The sentence for by, such as "from the dashboard; Observer could not tell which program sent it". */
  by_words?: string;
};

/** The words on the close button: one replay saw the attack not work once. */
export const CLOSE_BUTTON_LABEL = "Not reproduced by one replay";

/** What the close says, under the button. */
export const CLOSE_NOTE =
  "Closes this finding's row in findings as not reproduced, naming this replay. It says the attack did not work once in one fresh copy of the app while the control request still did. It is one replay's reading, not a statement that the flaw is gone, and a later test that finds it again opens it again.";

/** The line shown while the close is being asked for. */
export const CLOSE_BUSY_WORDS = "Closing the finding.";

/** What a close reads as for a run Observer made itself: a newer test of the same file and address, not a replay (nothing of an API access test is replayed; Observer sent its requests itself). */
export const RERUN_CLOSE_BUTTON_LABEL = "Not reproduced by a newer test";

/** What the close of a newer test says, under the button. */
export const RERUN_CLOSE_NOTE =
  "Closes this finding's row in findings as not reproduced, naming the newer test. It says that run's check on this operation came out with no mistake, with the same accounts and record id, after the finding was last seen. It is one run's reading, not a statement that the flaw is gone, and a later test that finds it again opens it again.";

/** CloseWords is the words of the close block that depend on who made the run (secAssessMaker): the heading, the button, the note under it and the line shown while it works. */
export type CloseWords = { heading: string; button: string; note: string; busy: string };

/** CLOSE_WORDS is the one table, chosen by the maker value the server sends. An agent's pen test closes from a replay, a run Observer made itself from a newer run of the test. */
export const CLOSE_WORDS: Readonly<Record<Maker, CloseWords>> = {
  agent: { heading: "Close from a replay", button: CLOSE_BUTTON_LABEL, note: CLOSE_NOTE, busy: CLOSE_BUSY_WORDS },
  observer: { heading: "Close from a newer test", button: RERUN_CLOSE_BUTTON_LABEL, note: RERUN_CLOSE_NOTE, busy: CLOSE_BUSY_WORDS },
};

/** The line a close an agent asked for would show. An agent cannot close, so this is the refusal's own sentence from the server; this is only the fallback. */
export const CLOSE_NOT_ASKED_WORDS = "The finding could not be closed.";

/** closesByFinding maps each finding id to its close state. */
export function closesByFinding(closes: readonly CloseState[] | null | undefined): Map<string, CloseState> {
  const out = new Map<string, CloseState>();
  for (const c of closes ?? []) {
    if (c && typeof c.finding === "string" && c.finding !== "") out.set(c.finding, c);
  }
  return out;
}

/** shortRunId is a run or replay id as the finding drawer's History shows it: the first eight characters and an ellipsis (the server's shortRunID). The stored id keeps all of it. */
export function shortRunId(id: string): string {
  const chars = Array.from(id);
  return chars.length > 8 ? `${chars.slice(0, 8).join("")}…` : id;
}

/** closeShown is one of the close block's sentences as the screen shows it: each run or replay id the sentence names in the short form History uses, and each time it names the way the page writes a time (`fmt`, the page's fmtDateTime). `ids` and `times` are the exact values the server built the sentence from, so only what is shown changes: the sentence and the stored values stay as they are. */
export function closeShown(text: string, ids: readonly (string | undefined)[], times: readonly (string | undefined)[], fmt: (iso: string) => string): string {
  let out = text;
  for (const t of times) if (t) out = out.split(t).join(fmt(t));
  const named = ids.filter((id): id is string => !!id).sort((a, b) => b.length - a.length);
  for (const id of named) out = out.split(id).join(shortRunId(id));
  return out;
}

/** closeNoticeLine is the compact line of a finding's row for a close that happened, a reopen a person made or a finding that came back: the server's sentence as the screen shows it (closeShown), or "". */
export function closeNoticeLine(c: CloseState | undefined, fmt: (iso: string) => string): string {
  const ref = c?.closed ?? c?.came_back ?? c?.reopened;
  return c && ref && c.notice ? closeShown(c.notice, [ref.replay, ref.newer, ref.run], [ref.replay_at, ref.newer_at], fmt) : "";
}
